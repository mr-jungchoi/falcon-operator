package common

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	unsupportedFieldsAction = "Reconcile"

	// AITapTokenField is the path of the AI-DR collector token, which is replaced by useExistingSecret.
	AITapTokenField = "spec.injector.aitap.aidrCollectorApiToken"
)

// InlineSecretFields returns the paths of the credential fields that are set in a resource: the Falcon API client ID
// and secret and the provisioning token. Either argument may be nil. Only paths are returned, never values.
func InlineSecretFields(api *v1alpha1.FalconAPI, sensor *v1alpha1.FalconSensor) []string {
	return inlineSecretFieldsAt("spec", api, sensor)
}

func inlineSecretFieldsAt(prefix string, api *v1alpha1.FalconAPI, sensor *v1alpha1.FalconSensor) []string {
	var fields []string
	if api != nil {
		if api.ClientId != "" {
			fields = append(fields, prefix+".falcon_api.client_id")
		}
		if api.ClientSecret != "" {
			fields = append(fields, prefix+".falcon_api.client_secret")
		}
	}
	if sensor != nil && sensor.PToken != "" {
		fields = append(fields, prefix+".falcon.provisioning_token")
	}
	return fields
}

// AITapInlineSecretFields returns the path of the AI-DR collector token when it is set in the resource.
func AITapInlineSecretFields(aitap v1alpha1.AITapSpec) []string {
	if aitap.AidrCollectorApiToken != "" {
		return []string{AITapTokenField}
	}
	return nil
}

// FalconDeploymentInlineSecretFields returns the paths of the credentials set anywhere in a FalconDeployment spec: its
// own falcon_api and the specs it passes to the resources it creates. Those resources do not report themselves,
// since the user wrote the values here.
func FalconDeploymentInlineSecretFields(spec *v1alpha1.FalconDeploymentSpec) []string {
	fields := inlineSecretFieldsAt("spec", spec.FalconAPI, nil)
	fields = append(fields, inlineSecretFieldsAt("spec.falconAdmission", spec.FalconAdmission.FalconAPI, &spec.FalconAdmission.Falcon)...)
	fields = append(fields, inlineSecretFieldsAt("spec.falconNodeSensor", spec.FalconNodeSensor.FalconAPI, &spec.FalconNodeSensor.Falcon.FalconSensor)...)
	fields = append(fields, inlineSecretFieldsAt("spec.falconImageAnalyzer", spec.FalconImageAnalyzer.FalconAPI, nil)...)
	fields = append(fields, inlineSecretFieldsAt("spec.falconContainerSensor", spec.FalconContainerSensor.FalconAPI, &spec.FalconContainerSensor.Falcon)...)
	if spec.FalconContainerSensor.Injector.AITap.AidrCollectorApiToken != "" {
		fields = append(fields, "spec.falconContainerSensor.injector.aitap.aidrCollectorApiToken")
	}
	return fields
}

// replacement names the key that replaces an unsupported field.
func replacement(field string) string {
	switch {
	case strings.HasSuffix(field, ".client_id"):
		return "falcon-client-id"
	case strings.HasSuffix(field, ".client_secret"):
		return "falcon-client-secret"
	case strings.HasSuffix(field, ".provisioning_token"):
		return "falcon-provisioning-token"
	}
	return ""
}

// UnsupportedFieldsMessage names every field and where to set it instead. It never includes a value.
func UnsupportedFieldsMessage(fields []string) string {
	var parts []string
	for _, f := range fields {
		if strings.HasSuffix(f, ".aidrCollectorApiToken") {
			parts = append(parts, fmt.Sprintf("%s is no longer supported; create the AI-DR Secret yourself and set injector.aitap.useExistingSecret with injector.aitap.aidrSecretName", f))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s is no longer supported; set %s in the falconSecret Secret instead", f, replacement(f)))
	}
	msg := strings.Join(parts, "; ")
	return msg + ". Remove the field(s) and create the Secret in the installNamespace to resume reconciliation."
}

// UnsupportedFieldsError reports credential fields that a resource still sets. It carries only paths.
type UnsupportedFieldsError struct {
	Fields  []string
	Message string
}

func (e *UnsupportedFieldsError) Error() string { return e.Message }

// UnsupportedFieldsReporter stops the reconciliation of a resource that still sets credential fields that are no
// longer supported. The zero value is ready to use. Each reconciler owns one, so the Warning event and the log entry
// are written once per object generation rather than on every reconcile.
type UnsupportedFieldsReporter struct {
	mu       sync.Mutex
	reported map[types.UID]int64
}

// Check returns a terminal error naming fields after it records a Failed condition and emits one Warning event. It
// returns nil, and removes a Failed condition it wrote earlier, when no field is set. It also returns nil for a
// resource that is being deleted, so it can still be finalized, and for one controlled by a FalconDeployment, which
// reports its own spec instead. Call it right after reading obj, before reading the falconSecret Secret and before
// touching any workload. conditions must point at the conditions of obj.
func (r *UnsupportedFieldsReporter) Check(ctx context.Context, c client.Client, log logr.Logger, recorder events.EventRecorder,
	obj client.Object, conditions *[]metav1.Condition, fields []string) error {
	if obj.GetDeletionTimestamp() != nil || isControlledByFalconDeployment(obj) {
		return nil
	}
	if len(fields) == 0 {
		return r.clear(ctx, c, obj, conditions)
	}

	ferr := &UnsupportedFieldsError{Fields: fields, Message: UnsupportedFieldsMessage(fields)}
	if r.firstReport(obj) {
		log.Error(ferr, "Reconciliation stopped until the unsupported fields are removed", "fields", fields)
		if recorder != nil {
			recorder.Eventf(obj, nil, corev1.EventTypeWarning, v1alpha1.ReasonUnsupportedField, unsupportedFieldsAction, "%s", ferr.Message)
		}
	}
	if err := r.set(ctx, c, obj, conditions, ferr); err != nil {
		return err
	}
	return reconcile.TerminalError(ferr)
}

func (r *UnsupportedFieldsReporter) firstReport(obj client.Object) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if gen, ok := r.reported[obj.GetUID()]; ok && gen == obj.GetGeneration() {
		return false
	}
	if r.reported == nil {
		r.reported = make(map[types.UID]int64)
	}
	r.reported[obj.GetUID()] = obj.GetGeneration()
	return true
}

func (r *UnsupportedFieldsReporter) set(ctx context.Context, c client.Client, obj client.Object, conditions *[]metav1.Condition, ferr *UnsupportedFieldsError) error {
	want := metav1.Condition{Type: v1alpha1.ConditionFailed, Status: metav1.ConditionFalse, Reason: v1alpha1.ReasonUnsupportedField, Message: ferr.Message}
	if cur := meta.FindStatusCondition(*conditions, want.Type); cur != nil && cur.Reason == want.Reason &&
		cur.Message == want.Message && cur.ObservedGeneration == obj.GetGeneration() {
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			return err
		}
		want.ObservedGeneration = obj.GetGeneration()
		meta.SetStatusCondition(conditions, want)
		return c.Status().Update(ctx, obj)
	})
}

func (r *UnsupportedFieldsReporter) clear(ctx context.Context, c client.Client, obj client.Object, conditions *[]metav1.Condition) error {
	if cur := meta.FindStatusCondition(*conditions, v1alpha1.ConditionFailed); cur == nil || cur.Reason != v1alpha1.ReasonUnsupportedField {
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			return err
		}
		if cur := meta.FindStatusCondition(*conditions, v1alpha1.ConditionFailed); cur == nil || cur.Reason != v1alpha1.ReasonUnsupportedField {
			return nil
		}
		meta.RemoveStatusCondition(conditions, v1alpha1.ConditionFailed)
		return c.Status().Update(ctx, obj)
	})
}

func isControlledByFalconDeployment(obj client.Object) bool {
	ref := metav1.GetControllerOf(obj)
	return ref != nil && ref.Kind == "FalconDeployment" && strings.HasPrefix(ref.APIVersion, v1alpha1.GroupVersion.Group+"/")
}
