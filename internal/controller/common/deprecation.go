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
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	deprecationAction = "Reconcile"

	// AITapTokenField is the path of the AI-DR collector token, which has useExistingSecret as its replacement instead of falconSecret.
	AITapTokenField = "spec.injector.aitap.aidrCollectorApiToken"
)

// InlineSecretFields returns the paths of the credentials set in the spec of a legacy resource. It must be called on
// the spec as read from the API server: injecting the falconSecret values overwrites these fields in memory.
// Only the paths are returned, never the values.
func InlineSecretFields(api *v1alpha1.FalconAPI, sensor *v1alpha1.FalconSensor) []string {
	var fields []string
	if api != nil {
		if api.ClientId != "" {
			fields = append(fields, "spec.falcon_api.client_id")
		}
		if api.ClientSecret != "" {
			fields = append(fields, "spec.falcon_api.client_secret")
		}
	}
	if sensor != nil && sensor.PToken != "" {
		fields = append(fields, "spec.falcon.provisioning_token")
	}
	return fields
}

// AITapInlineSecretFields returns the path of the AI-DR collector token if it is set in the spec.
func AITapInlineSecretFields(aitap v1alpha1.AITapSpec) []string {
	if aitap.AidrCollectorApiToken == "" {
		return nil
	}
	return []string{AITapTokenField}
}

// FalconDeploymentInlineSecretFields returns the paths of the credentials set anywhere in a FalconDeployment spec: its
// own falcon_api and the specs it passes to the resources it creates. Those resources do not report themselves, since
// the user wrote the values here.
func FalconDeploymentInlineSecretFields(spec *v1alpha1.FalconDeploymentSpec) []string {
	fields := InlineSecretFields(spec.FalconAPI, nil)
	for _, child := range []struct {
		section string
		fields  []string
	}{
		{"falconAdmission", InlineSecretFields(spec.FalconAdmission.FalconAPI, &spec.FalconAdmission.Falcon)},
		{"falconNodeSensor", InlineSecretFields(spec.FalconNodeSensor.FalconAPI, &spec.FalconNodeSensor.Falcon.FalconSensor)},
		{"falconImageAnalyzer", InlineSecretFields(spec.FalconImageAnalyzer.FalconAPI, nil)},
		{"falconContainerSensor", append(InlineSecretFields(spec.FalconContainerSensor.FalconAPI, &spec.FalconContainerSensor.Falcon),
			AITapInlineSecretFields(spec.FalconContainerSensor.Injector.AITap)...)},
	} {
		for _, f := range child.fields {
			fields = append(fields, "spec."+child.section+"."+strings.TrimPrefix(f, "spec."))
		}
	}
	return fields
}

// DeprecatedFieldsError reports credential fields that a resource still sets but no longer supports. It carries only the
// field paths, never their values.
type DeprecatedFieldsError struct {
	// Fields are the paths of the fields that are set.
	Fields []string
	// Message names every field and its replacement.
	Message string
}

func (e *DeprecatedFieldsError) Error() string { return e.Message }

// DeprecationReporter turns credential fields set directly in a resource spec into an error that stops reconciliation,
// and into a Warning event and a log entry. The zero value is ready to use. Each reconciler owns one, so the event and
// the log entry are written once per object generation rather than on every reconcile, and again when the user edits the
// spec.
type DeprecationReporter struct {
	mu       sync.Mutex
	reported map[types.UID]int64
}

// Report returns a DeprecatedFieldsError naming fields, or nil when there is nothing to report: no field is set, obj is
// being deleted so that it can still be finalized, or obj is controlled by a FalconDeployment, which reports its own spec
// instead. When it returns an error it also emits one Warning event on obj and logs the error, unless it already did
// for this generation of obj. A nil recorder skips the event.
func (r *DeprecationReporter) Report(log logr.Logger, recorder events.EventRecorder, obj client.Object, fields []string) *DeprecatedFieldsError {
	if len(fields) == 0 || obj.GetDeletionTimestamp() != nil || isControlledByFalconDeployment(obj) {
		return nil
	}

	err := &DeprecatedFieldsError{Fields: fields, Message: deprecatedFieldsMessage(fields)}

	r.mu.Lock()
	gen, seen := r.reported[obj.GetUID()]
	if seen && gen == obj.GetGeneration() {
		r.mu.Unlock()
		return err
	}
	if r.reported == nil {
		r.reported = make(map[types.UID]int64)
	}
	r.reported[obj.GetUID()] = obj.GetGeneration()
	r.mu.Unlock()

	log.Error(err, "Reconciliation stopped until the unsupported fields are removed", "fields", fields)
	if recorder != nil {
		recorder.Eventf(obj, nil, corev1.EventTypeWarning, v1alpha1.ReasonDeprecatedField, deprecationAction, "%s", err.Message)
	}
	return err
}

func deprecatedFieldsMessage(fields []string) string {
	var legacy, aitap bool
	for _, f := range fields {
		if strings.HasSuffix(f, ".aidrCollectorApiToken") {
			aitap = true
		} else {
			legacy = true
		}
	}
	var replacements []string
	if legacy {
		replacements = append(replacements, "falconSecret")
	}
	if aitap {
		replacements = append(replacements, "aitap.useExistingSecret with aitap.aidrSecretName")
	}

	noun, verb := "field", "is"
	if len(fields) > 1 {
		noun, verb = "fields", "are"
	}
	return fmt.Sprintf("%s %s no longer supported; use %s instead. Remove the %s to resume reconciliation.",
		strings.Join(fields, ", "), verb, strings.Join(replacements, " and "), noun)
}

// Check stops the reconciliation of obj while it sets fields it no longer supports. Call it right after reading obj
// and before injecting falconSecret values, which overwrite the same fields in memory. conditions must point at the
// conditions of obj.
//
// When fields is not empty and obj is neither being deleted nor controlled by a FalconDeployment, Check records the
// Failed condition on obj, emits the event, logs the error, and returns it as a terminal error: the caller must return
// it without touching any workload. Otherwise it returns nil, after removing a Failed condition left by an earlier
// pass once the fields are gone, so the condition does not outlive them. obj is re-fetched when a condition is written.
func (r *DeprecationReporter) Check(ctx context.Context, c client.Client, log logr.Logger, recorder events.EventRecorder, obj client.Object, conditions *[]metav1.Condition, fields []string) error {
	report := r.Report(log, recorder, obj, fields)
	if report == nil {
		if len(fields) == 0 {
			return clearDeprecatedFieldsCondition(ctx, c, obj, conditions)
		}
		return nil
	}

	if err := setDeprecatedFieldsCondition(ctx, c, obj, conditions, report); err != nil {
		return err
	}
	return reconcile.TerminalError(report)
}

func setDeprecatedFieldsCondition(ctx context.Context, c client.Client, obj client.Object, conditions *[]metav1.Condition, report *DeprecatedFieldsError) error {
	want := metav1.Condition{
		Type:    v1alpha1.ConditionFailed,
		Status:  metav1.ConditionFalse,
		Reason:  v1alpha1.ReasonDeprecatedField,
		Message: report.Message,
	}
	if cur := meta.FindStatusCondition(*conditions, want.Type); cur != nil && cur.Status == want.Status &&
		cur.Reason == want.Reason && cur.Message == want.Message && cur.ObservedGeneration == obj.GetGeneration() {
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

// clearDeprecatedFieldsCondition removes the Failed condition of obj if setDeprecatedFieldsCondition wrote it. A Failed
// condition with another reason is left alone.
func clearDeprecatedFieldsCondition(ctx context.Context, c client.Client, obj client.Object, conditions *[]metav1.Condition) error {
	if cur := meta.FindStatusCondition(*conditions, v1alpha1.ConditionFailed); cur == nil || cur.Reason != v1alpha1.ReasonDeprecatedField {
		return nil
	}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			return err
		}
		if cur := meta.FindStatusCondition(*conditions, v1alpha1.ConditionFailed); cur == nil || cur.Reason != v1alpha1.ReasonDeprecatedField {
			return nil
		}
		meta.RemoveStatusCondition(conditions, v1alpha1.ConditionFailed)
		return c.Status().Update(ctx, obj)
	})
}

func isControlledByFalconDeployment(obj client.Object) bool {
	owner := metav1.GetControllerOf(obj)
	if owner == nil || owner.Kind != "FalconDeployment" {
		return false
	}
	gv, err := schema.ParseGroupVersion(owner.APIVersion)
	return err == nil && gv.Group == v1alpha1.GroupVersion.Group
}
