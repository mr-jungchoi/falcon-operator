package common

import (
	"context"
	"errors"
	"strings"
	"testing"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	testClientID     = "test-client-id-value"
	testClientSecret = "test-client-secret-value"
	testToken        = "0123abcd"
)

func secretReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

func userSecret(ns string, data map[string]string) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "falcon-creds", Namespace: ns}, Data: map[string][]byte{}}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	return s
}

var enabled = falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds"}

func TestLoadFalconSecret_Disabled(t *testing.T) {
	// Catches: reading a Secret when falconSecret is off.
	got, err := LoadFalconSecret(context.Background(), secretReader(t), falconv1alpha1.FalconSecret{}, "falcon-system", true)
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestLoadFalconSecret_ReadsFromInstallNamespace(t *testing.T) {
	// Catches: reading from a namespace other than installNamespace when namespace is unset.
	r := secretReader(t,
		userSecret("falcon-system", map[string]string{"falcon-client-id": testClientID, "falcon-client-secret": testClientSecret, "falcon-provisioning-token": testToken}),
		userSecret("elsewhere", map[string]string{"falcon-client-id": "wrong"}))
	got, err := LoadFalconSecret(context.Background(), r, enabled, "falcon-system", true)
	require.NoError(t, err)
	assert.Equal(t, testClientID, got.ClientID)
	assert.Equal(t, testClientSecret, got.ClientSecret)
	assert.True(t, got.HasProvisioningToken)
	assert.NotEmpty(t, got.ResourceVersion)
	assert.Equal(t, "falcon-creds", got.Name)
}

func TestLoadFalconSecret_NamespaceMismatch(t *testing.T) {
	// Catches: silently reading a Secret from a namespace the pods cannot use.
	fs := enabled
	fs.Namespace = "falcon-secrets"
	_, err := LoadFalconSecret(context.Background(), secretReader(t), fs, "falcon-system", true)
	var se *FalconSecretError
	require.True(t, errors.As(err, &se))
	assert.Equal(t, falconv1alpha1.ReasonFalconSecretNamespace, se.Reason)
	assert.Contains(t, se.Error(), "falcon-secrets")
	assert.Contains(t, se.Error(), "falcon-system")
}

func TestLoadFalconSecret_Missing(t *testing.T) {
	// Catches: treating a missing Secret as a transient API error, which would crash-loop instead of reporting.
	_, err := LoadFalconSecret(context.Background(), secretReader(t), enabled, "falcon-system", true)
	var se *FalconSecretError
	require.True(t, errors.As(err, &se))
	assert.Equal(t, falconv1alpha1.ReasonFalconSecretNotFound, se.Reason)
	assert.Contains(t, se.Error(), "falcon-creds")
	assert.Contains(t, se.Error(), "falcon-system")
}

func TestLoadFalconSecret_MissingRequiredKeysNamesKeyNotValue(t *testing.T) {
	// Catches: not naming which key is missing, or including a value in the message.
	r := secretReader(t, userSecret("falcon-system", map[string]string{"falcon-client-id": testClientID}))
	_, err := LoadFalconSecret(context.Background(), r, enabled, "falcon-system", true)
	var se *FalconSecretError
	require.True(t, errors.As(err, &se))
	assert.Equal(t, falconv1alpha1.ReasonFalconSecretInvalid, se.Reason)
	assert.Contains(t, se.Error(), "falcon-client-secret")
	assert.NotContains(t, se.Error(), testClientID)
}

func TestLoadFalconSecret_BlankKeyCountsAsMissing(t *testing.T) {
	// Catches: accepting whitespace-only values.
	r := secretReader(t, userSecret("falcon-system", map[string]string{"falcon-client-id": "  ", "falcon-client-secret": testClientSecret}))
	_, err := LoadFalconSecret(context.Background(), r, enabled, "falcon-system", true)
	var se *FalconSecretError
	require.True(t, errors.As(err, &se))
	assert.Contains(t, se.Error(), "falcon-client-id")
}

func TestLoadFalconSecret_APIKeysOptionalWhenAPINotNeeded(t *testing.T) {
	// Catches: demanding API keys when only the provisioning token is used (air-gapped install).
	r := secretReader(t, userSecret("falcon-system", map[string]string{"falcon-provisioning-token": testToken}))
	got, err := LoadFalconSecret(context.Background(), r, enabled, "falcon-system", false)
	require.NoError(t, err)
	assert.True(t, got.HasProvisioningToken)
	assert.Empty(t, got.ClientID)
}

func TestLoadFalconSecret_ResourceVersionTracksSecret(t *testing.T) {
	// Catches: a version that does not change when the Secret changes, so pods would never roll.
	ctx := context.Background()
	sec := userSecret("falcon-system", map[string]string{"falcon-client-id": testClientID, "falcon-client-secret": testClientSecret})
	c := fake.NewClientBuilder().WithScheme(func() *runtime.Scheme {
		s := runtime.NewScheme()
		_ = clientgoscheme.AddToScheme(s)
		return s
	}()).WithObjects(sec).Build()
	before, err := LoadFalconSecret(ctx, c, enabled, "falcon-system", true)
	require.NoError(t, err)
	again, err := LoadFalconSecret(ctx, c, enabled, "falcon-system", true)
	require.NoError(t, err)
	assert.Equal(t, before.ResourceVersion, again.ResourceVersion, "no change, no new version")

	stored := &corev1.Secret{}
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(sec), stored))
	stored.Data["falcon-client-secret"] = []byte("rotated")
	require.NoError(t, c.Update(ctx, stored))
	after, err := LoadFalconSecret(ctx, c, enabled, "falcon-system", true)
	require.NoError(t, err)
	assert.NotEqual(t, before.ResourceVersion, after.ResourceVersion)
	assert.False(t, strings.Contains(after.ResourceVersion, "rotated"))
}

func podTemplate() *corev1.PodTemplateSpec {
	return &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
		InitContainers: []corev1.Container{{Name: "init"}},
		Containers:     []corev1.Container{{Name: "a", Env: []corev1.EnvVar{{Name: "X", Value: "1"}}}, {Name: "b"}},
	}}
}

func TestApplyFalconSecret_Nil(t *testing.T) {
	// Catches: adding env or an annotation when falconSecret is off.
	tmpl := podTemplate()
	ApplyFalconSecret(tmpl, nil, SecretEnvProvisioningToken)
	assert.Empty(t, tmpl.Annotations)
	assert.Len(t, tmpl.Spec.Containers[0].Env, 1)
}

func TestApplyFalconSecret_TokenAndVersion(t *testing.T) {
	// Catches: wrong containers, or an annotation that is not the Secret resourceVersion.
	tmpl := podTemplate()
	ApplyFalconSecret(tmpl, &FalconSecretData{Name: "falcon-creds", ResourceVersion: "42"}, SecretEnvProvisioningToken)
	assert.Equal(t, "42", tmpl.Annotations[SecretVersionAnnotation])
	for _, c := range tmpl.Spec.Containers {
		var found bool
		for _, e := range c.Env {
			if e.Name == "FALCONCTL_OPT_PROVISIONING_TOKEN" {
				found = true
				assert.Equal(t, "falcon-creds", e.ValueFrom.SecretKeyRef.Name)
			}
		}
		assert.True(t, found, c.Name)
	}
	assert.Empty(t, tmpl.Spec.InitContainers[0].Env, "init containers are not given the token")
}

func TestApplyFalconSecret_APIEnv(t *testing.T) {
	tmpl := podTemplate()
	ApplyFalconSecret(tmpl, &FalconSecretData{Name: "falcon-creds", ResourceVersion: "7"}, SecretEnvImageAnalyzerAPI)
	names := map[string]bool{}
	for _, e := range tmpl.Spec.Containers[0].Env {
		names[e.Name] = true
	}
	assert.True(t, names["AGENT_CLIENT_ID"] && names["AGENT_CLIENT_SECRET"] && names["X"])
	assert.False(t, names["FALCONCTL_OPT_PROVISIONING_TOKEN"])
}

func TestApplyFalconSecret_NoDuplicateOnReapply(t *testing.T) {
	// Catches: env growing on every reconcile, which would roll pods in a loop.
	tmpl := podTemplate()
	d := &FalconSecretData{Name: "s", ResourceVersion: "1"}
	ApplyFalconSecret(tmpl, d, SecretEnvProvisioningToken)
	ApplyFalconSecret(tmpl, d, SecretEnvProvisioningToken)
	assert.Len(t, tmpl.Spec.Containers[0].Env, 2)
}

func TestFalconSecretData_RequireAPI(t *testing.T) {
	// Catches: demanding the API keys when the Secret has them, or naming no key when one is missing.
	assert.NoError(t, (&FalconSecretData{Name: "s", Namespace: "n", ClientID: "a", ClientSecret: "b"}).RequireAPI())
	err := (&FalconSecretData{Name: "s", Namespace: "n", ClientID: "a"}).RequireAPI()
	var se *FalconSecretError
	require.True(t, errors.As(err, &se))
	assert.Contains(t, se.Message, "falcon-client-secret")
	assert.NotContains(t, se.Message, "falcon-client-id")
}

func resolveFixture(t *testing.T, secrets ...client.Object) (client.Client, *falconv1alpha1.FalconAdmission, *events.FakeRecorder) {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, falconv1alpha1.AddToScheme(scheme))
	cr := &falconv1alpha1.FalconAdmission{ObjectMeta: metav1.ObjectMeta{Name: "falcon-kac", UID: "u1", Generation: 1}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(secrets, cr)...).WithStatusSubresource(cr).Build()
	return c, cr, events.NewFakeRecorder(10)
}

func TestResolveFalconSecret(t *testing.T) {
	ctx := context.Background()
	needAPI := func(*FalconSecretData) bool { return true }

	t.Run("disabled is not an error and reads nothing", func(t *testing.T) {
		c, cr, rec := resolveFixture(t)
		data, stop, err := ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, falconv1alpha1.FalconSecret{}, "ns", needAPI)
		require.NoError(t, err)
		assert.False(t, stop)
		assert.Nil(t, data)
	})

	t.Run("a missing Secret stops without an error and records the cause", func(t *testing.T) {
		// Catches: returning an error, which would retry with backoff instead of waiting for the Secret watch.
		c, cr, rec := resolveFixture(t)
		_, stop, err := ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, enabled, "falcon-system", needAPI)
		require.NoError(t, err)
		assert.True(t, stop)
		cond := meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
		require.NotNil(t, cond)
		assert.Equal(t, falconv1alpha1.ReasonFalconSecretNotFound, cond.Reason)
		assert.Len(t, rec.Events, 1)

		// Same cause again: no second event.
		_, stop, err = ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, enabled, "falcon-system", needAPI)
		require.NoError(t, err)
		assert.True(t, stop)
		assert.Len(t, rec.Events, 1)
	})

	t.Run("API keys are required only when the caller needs the API", func(t *testing.T) {
		sec := userSecret("falcon-system", map[string]string{"falcon-provisioning-token": testToken})
		c, cr, rec := resolveFixture(t, sec)
		_, stop, err := ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, enabled, "falcon-system", func(*FalconSecretData) bool { return false })
		require.NoError(t, err)
		assert.False(t, stop)

		_, stop, err = ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, enabled, "falcon-system", needAPI)
		require.NoError(t, err)
		assert.True(t, stop)
		cond := meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
		require.NotNil(t, cond)
		assert.Equal(t, falconv1alpha1.ReasonFalconSecretInvalid, cond.Reason)
		assert.Contains(t, cond.Message, "falcon-client-id")
	})

	t.Run("the condition clears once the Secret is usable", func(t *testing.T) {
		// Catches: a stale Failed condition outliving the problem.
		c, cr, rec := resolveFixture(t)
		_, stop, _ := ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, enabled, "falcon-system", needAPI)
		require.True(t, stop)
		require.NoError(t, c.Create(ctx, userSecret("falcon-system", map[string]string{"falcon-client-id": testClientID, "falcon-client-secret": testClientSecret})))
		data, stop, err := ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, enabled, "falcon-system", needAPI)
		require.NoError(t, err)
		assert.False(t, stop)
		require.NotNil(t, data)
		assert.Nil(t, meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed))
	})

	t.Run("an unrelated Failed condition is left alone", func(t *testing.T) {
		c, cr, rec := resolveFixture(t, userSecret("falcon-system", map[string]string{"falcon-client-id": testClientID, "falcon-client-secret": testClientSecret}))
		cr.Status.Conditions = []metav1.Condition{{Type: falconv1alpha1.ConditionFailed, Status: metav1.ConditionFalse, Reason: falconv1alpha1.ReasonReqNotMet, Message: "other"}}
		require.NoError(t, c.Status().Update(ctx, cr))
		_, _, err := ResolveFalconSecret(ctx, c, c, logr.Discard(), rec, cr, &cr.Status.Conditions, enabled, "falcon-system", needAPI)
		require.NoError(t, err)
		cond := meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
		require.NotNil(t, cond)
		assert.Equal(t, falconv1alpha1.ReasonReqNotMet, cond.Reason)
	})
}
