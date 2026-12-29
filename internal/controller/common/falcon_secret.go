package common

import (
	"context"
	"errors"
	"fmt"
	"strings"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	pkgcommon "github.com/crowdstrike/falcon-operator/pkg/common"
	"github.com/crowdstrike/falcon-operator/pkg/falcon_secret"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// SecretVersionAnnotation is set on pod templates to the resourceVersion of the falconSecret Secret, so the pods
	// roll when the Secret is written. It is a version, never a hash of the data.
	SecretVersionAnnotation = pkgcommon.FalconSecretVersionAnnotation

	// Keys read from the falconSecret Secret.
	SecretKeyClientID          = "falcon-client-id"
	SecretKeyClientSecret      = "falcon-client-secret"
	SecretKeyCID               = "falcon-cid"
	SecretKeyProvisioningToken = "falcon-provisioning-token"
)

// FalconSecretError reports a problem with the falconSecret Secret. It names the Secret and the keys, never values.
type FalconSecretError struct {
	Reason  string
	Message string
}

func (e *FalconSecretError) Error() string { return e.Message }

// FalconSecretData is what the operator knows about the falconSecret Secret. The credential values stay in this value
// for the length of a reconcile: they are never stored on a custom resource, ConfigMap, or operator-owned Secret.
type FalconSecretData struct {
	Name                 string
	Namespace            string
	ResourceVersion      string
	ClientID             string
	ClientSecret         string
	CID                  *string
	HasProvisioningToken bool
}

// APIConfig returns the gofalcon configuration for the Falcon API, or nil when the Secret has no client ID and secret.
func (d *FalconSecretData) APIConfig(cloudRegion, hostOverride string) *falcon.ApiConfig {
	if d == nil || d.ClientID == "" || d.ClientSecret == "" {
		return nil
	}
	fa := falconv1alpha1.FalconAPI{CloudRegion: cloudRegion, HostOverride: hostOverride}
	return fa.ApiConfig(d.ClientID, d.ClientSecret)
}

// LoadFalconSecret reads the falconSecret Secret from installNamespace. It returns nil when falconSecret is not enabled.
// When needAPI is true, falcon-client-id and falcon-client-secret are required. The errors it returns are
// *FalconSecretError, so a missing Secret or key is reported on the resource instead of retried with backoff.
func LoadFalconSecret(ctx context.Context, reader client.Reader, fs falconv1alpha1.FalconSecret, installNamespace string, needAPI bool) (*FalconSecretData, error) {
	if !fs.Enabled {
		return nil, nil
	}
	if err := fs.CheckNamespace(installNamespace); err != nil {
		return nil, &FalconSecretError{Reason: falconv1alpha1.ReasonFalconSecretNamespace, Message: err.Error()}
	}
	if fs.SecretName == "" {
		return nil, &FalconSecretError{Reason: falconv1alpha1.ReasonFalconSecretInvalid,
			Message: "falconSecret.secretName is required when falconSecret is enabled"}
	}

	secret := &corev1.Secret{}
	if err := reader.Get(ctx, types.NamespacedName{Name: fs.SecretName, Namespace: installNamespace}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, &FalconSecretError{Reason: falconv1alpha1.ReasonFalconSecretNotFound,
				Message: fmt.Sprintf("Secret %q not found in installNamespace %q; create it with the keys %s and %s",
					fs.SecretName, installNamespace, SecretKeyClientID, SecretKeyClientSecret)}
		}
		return nil, err
	}

	clientID, clientSecret := falcon_secret.GetFalconCredsFromSecret(secret)
	data := &FalconSecretData{
		Name:                 fs.SecretName,
		Namespace:            installNamespace,
		ResourceVersion:      secret.ResourceVersion,
		ClientID:             clientID,
		ClientSecret:         clientSecret,
		CID:                  falcon_secret.GetFalconCIDFromSecret(secret),
		HasProvisioningToken: falcon_secret.GetFalconProvisioningTokenFromSecret(secret) != "",
	}
	if needAPI {
		if err := data.RequireAPI(); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// RequireAPI returns a *FalconSecretError naming the missing key when the Secret lacks falcon-client-id or
// falcon-client-secret. Call it once the resource turns out to need the Falcon API, for example to look up the CID or
// to find the image.
func (d *FalconSecretData) RequireAPI() error {
	var missing []string
	if d.ClientID == "" {
		missing = append(missing, SecretKeyClientID)
	}
	if d.ClientSecret == "" {
		missing = append(missing, SecretKeyClientSecret)
	}
	if len(missing) == 0 {
		return nil
	}
	return &FalconSecretError{Reason: falconv1alpha1.ReasonFalconSecretInvalid,
		Message: fmt.Sprintf("Secret %q in installNamespace %q is missing required key(s): %s",
			d.Name, d.Namespace, strings.Join(missing, ", "))}
}

// ReportFalconSecretError writes a FalconSecretError to the resource as a Failed condition and one Warning event per
// change. It is the shared handling of a missing or invalid falconSecret Secret: the controller stops before it
// creates or rolls a workload and returns without an error, because the Secret watch retries when the Secret changes.
// handled is true when err was a FalconSecretError; any other error is returned unchanged with handled false.
func ReportFalconSecretError(ctx context.Context, c client.Client, log logr.Logger, recorder events.EventRecorder,
	obj client.Object, conditions *[]metav1.Condition, err error) (handled bool, rerr error) {
	var se *FalconSecretError
	if !errors.As(err, &se) {
		return false, err
	}
	log.Info("falconSecret is not usable yet", "reason", se.Reason, "message", se.Message)
	want := metav1.Condition{Type: falconv1alpha1.ConditionFailed, Status: metav1.ConditionFalse, Reason: se.Reason, Message: se.Message}
	cur := meta.FindStatusCondition(*conditions, want.Type)
	if cur == nil || cur.Reason != want.Reason || cur.Message != want.Message || cur.ObservedGeneration != obj.GetGeneration() {
		werr := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			if gerr := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); gerr != nil {
				return gerr
			}
			want.ObservedGeneration = obj.GetGeneration()
			meta.SetStatusCondition(conditions, want)
			return c.Status().Update(ctx, obj)
		})
		if werr != nil {
			return true, werr
		}
		if recorder != nil {
			recorder.Eventf(obj, nil, corev1.EventTypeWarning, se.Reason, "Reconcile", "%s", se.Message)
		}
	}
	return true, nil
}

// ClearFalconSecretCondition removes a Failed condition that ReportFalconSecretError wrote, once the Secret is usable.
func ClearFalconSecretCondition(ctx context.Context, c client.Client, obj client.Object, conditions *[]metav1.Condition) error {
	cur := meta.FindStatusCondition(*conditions, falconv1alpha1.ConditionFailed)
	if cur == nil || !isFalconSecretReason(cur.Reason) {
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			return err
		}
		if cur := meta.FindStatusCondition(*conditions, falconv1alpha1.ConditionFailed); cur == nil || !isFalconSecretReason(cur.Reason) {
			return nil
		}
		meta.RemoveStatusCondition(conditions, falconv1alpha1.ConditionFailed)
		return c.Status().Update(ctx, obj)
	})
}

func isFalconSecretReason(reason string) bool {
	switch reason {
	case falconv1alpha1.ReasonFalconSecretNotFound, falconv1alpha1.ReasonFalconSecretInvalid, falconv1alpha1.ReasonFalconSecretNamespace:
		return true
	}
	return false
}

// SecretEnvKind selects which falconSecret keys a workload reads as environment variables.
type SecretEnvKind int

const (
	// SecretEnvProvisioningToken adds FALCONCTL_OPT_PROVISIONING_TOKEN, an optional key.
	SecretEnvProvisioningToken SecretEnvKind = iota
	// SecretEnvImageAnalyzerAPI adds AGENT_CLIENT_ID and AGENT_CLIENT_SECRET, both required.
	SecretEnvImageAnalyzerAPI
)

// ApplyFalconSecret sets what a workload needs to read the falconSecret Secret directly: secretKeyRef environment
// variables on every container of the pod template, and the SecretVersionAnnotation so the pods roll when the Secret
// is written. It does nothing when data is nil. Call it on the desired pod template, so the existing drift detection
// carries the change to workloads that an earlier operator version created.
func ApplyFalconSecret(tmpl *corev1.PodTemplateSpec, data *FalconSecretData, kind SecretEnvKind) {
	if tmpl == nil || data == nil {
		return
	}
	var env []corev1.EnvVar
	switch kind {
	case SecretEnvImageAnalyzerAPI:
		env = pkgcommon.ImageAnalyzerAPIEnvVars(data.Name)
	default:
		env = []corev1.EnvVar{pkgcommon.ProvisioningTokenEnvVar(data.Name)}
	}
	for i := range tmpl.Spec.Containers {
		c := &tmpl.Spec.Containers[i]
		for _, e := range env {
			c.Env = upsertEnv(c.Env, e)
		}
	}
	if tmpl.Annotations == nil {
		tmpl.Annotations = map[string]string{}
	}
	tmpl.Annotations[SecretVersionAnnotation] = data.ResourceVersion
}

func upsertEnv(envs []corev1.EnvVar, e corev1.EnvVar) []corev1.EnvVar {
	for i := range envs {
		if envs[i].Name == e.Name {
			envs[i] = e
			return envs
		}
	}
	return append(envs, e)
}

// ResolveFalconSecret is the one place controllers read the falconSecret Secret. It returns the loaded data, or nil
// when falconSecret is not enabled. needAPI reports, once the Secret is read, whether this reconcile has to call the
// Falcon API; only then are falcon-client-id and falcon-client-secret required.
//
// When the Secret is missing, names another namespace, or lacks a required key, it records a Failed condition and one
// Warning event naming the Secret and the key (never a value), and returns stop=true with a nil error: the controller
// must return without creating or rolling a workload, and the Secret watch reconciles it again when the Secret
// changes. A Failed condition left by an earlier pass is removed once the Secret is usable.
func ResolveFalconSecret(ctx context.Context, c client.Client, reader client.Reader, log logr.Logger, recorder events.EventRecorder,
	obj client.Object, conditions *[]metav1.Condition, fs falconv1alpha1.FalconSecret, installNamespace string,
	needAPI func(*FalconSecretData) bool) (data *FalconSecretData, stop bool, err error) {
	data, err = LoadFalconSecret(ctx, reader, fs, installNamespace, false)
	if err == nil && data != nil && needAPI != nil && needAPI(data) {
		err = data.RequireAPI()
	}
	if err != nil {
		handled, rerr := ReportFalconSecretError(ctx, c, log, recorder, obj, conditions, err)
		return nil, handled, rerr
	}
	if err := ClearFalconSecretCondition(ctx, c, obj, conditions); err != nil {
		return nil, false, err
	}
	return data, false, nil
}

// SyncFalconSecret makes the existing pod template carry the named environment variables and the
// SecretVersionAnnotation of the desired one, and reports whether it changed anything. Other environment variables are
// left alone. A variable the desired template does not have is removed from the existing one.
func SyncFalconSecret(existing, desired *corev1.PodTemplateSpec, names []string) bool {
	changed := false
	for i := range existing.Spec.Containers {
		if i >= len(desired.Spec.Containers) {
			break
		}
		have := &existing.Spec.Containers[i]
		for _, name := range names {
			var want *corev1.EnvVar
			for j := range desired.Spec.Containers[i].Env {
				if desired.Spec.Containers[i].Env[j].Name == name {
					want = &desired.Spec.Containers[i].Env[j]
				}
			}
			idx := -1
			for j := range have.Env {
				if have.Env[j].Name == name {
					idx = j
				}
			}
			switch {
			case want == nil && idx >= 0:
				have.Env = append(have.Env[:idx], have.Env[idx+1:]...)
				changed = true
			case want != nil && idx < 0:
				have.Env = append(have.Env, *want)
				changed = true
			case want != nil && !equality.Semantic.DeepEqual(have.Env[idx], *want):
				have.Env[idx] = *want
				changed = true
			}
		}
	}
	want, wanted := desired.Annotations[SecretVersionAnnotation]
	have, has := existing.Annotations[SecretVersionAnnotation]
	if wanted != has || want != have {
		if !wanted {
			delete(existing.Annotations, SecretVersionAnnotation)
		} else {
			if existing.Annotations == nil {
				existing.Annotations = map[string]string{}
			}
			existing.Annotations[SecretVersionAnnotation] = want
		}
		changed = true
	}
	return changed
}
