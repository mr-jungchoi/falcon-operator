package v1alpha1

import (
	"context"
	"testing"

	internalErrors "github.com/crowdstrike/falcon-operator/internal/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestIsConfigured(t *testing.T) {
	// Catches: treating an inline client ID and secret as configured API access, which is no longer supported.
	var nilAPI *FalconAPI
	assert.False(t, nilAPI.IsConfigured(FalconSecret{}))
	assert.True(t, nilAPI.IsConfigured(FalconSecret{Enabled: true}))
	assert.False(t, (&FalconAPI{}).IsConfigured(FalconSecret{}))
	assert.False(t, (&FalconAPI{ClientId: "abc123", ClientSecret: "secret"}).IsConfigured(FalconSecret{}))
	assert.True(t, (&FalconAPI{}).IsConfigured(FalconSecret{Enabled: true}))
}

func secretClient(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func TestApiConfigWithSecret_NotEnabled(t *testing.T) {
	// Catches: building a config from inline credentials when falconSecret is off.
	fa := &FalconAPI{ClientId: "abc123", ClientSecret: "secret", CloudRegion: "us-1"}
	cfg, err := fa.ApiConfigWithSecret(context.Background(), nil, FalconSecret{}, "falcon-system")
	assert.ErrorIs(t, err, internalErrors.ErrFalconSecretNotEnabled)
	assert.Empty(t, cfg.ClientId)
	assert.Empty(t, cfg.ClientSecret)

	var nilAPI *FalconAPI
	_, err = nilAPI.ApiConfigWithSecret(context.Background(), nil, FalconSecret{}, "falcon-system")
	assert.ErrorIs(t, err, internalErrors.ErrNilFalconAPIConfiguration)
}

func TestApiConfigWithSecret_ReadsInstallNamespace(t *testing.T) {
	// Catches: reading the Secret from a namespace other than installNamespace.
	r := secretClient(t,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "falcon-system"},
			Data: map[string][]byte{"falcon-client-id": []byte("the-id"), "falcon-client-secret": []byte("the-secret")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "other"},
			Data: map[string][]byte{"falcon-client-id": []byte("wrong"), "falcon-client-secret": []byte("wrong")}})
	fa := &FalconAPI{CloudRegion: "us-1", HostOverride: "api.example.test"}
	cfg, err := fa.ApiConfigWithSecret(context.Background(), r, FalconSecret{Enabled: true, SecretName: "creds"}, "falcon-system")
	require.NoError(t, err)
	assert.Equal(t, "the-id", cfg.ClientId)
	assert.Equal(t, "the-secret", cfg.ClientSecret)
	assert.Equal(t, "us-1", cfg.Cloud.String())
	assert.Equal(t, "api.example.test", cfg.HostOverride)
}

func TestApiConfigWithSecret_NamespaceMismatch(t *testing.T) {
	fs := FalconSecret{Enabled: true, SecretName: "creds", Namespace: "falcon-secrets"}
	_, err := (&FalconAPI{}).ApiConfigWithSecret(context.Background(), secretClient(t), fs, "falcon-system")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "falcon-secrets")
	assert.Contains(t, err.Error(), "falcon-system")
}

func TestApiConfigWithSecret_MissingCredentials(t *testing.T) {
	r := secretClient(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "falcon-system"},
		Data: map[string][]byte{"falcon-client-id": []byte("id")}})
	_, err := (&FalconAPI{}).ApiConfigWithSecret(context.Background(), r, FalconSecret{Enabled: true, SecretName: "creds"}, "falcon-system")
	assert.ErrorIs(t, err, internalErrors.ErrMissingFalconAPICredentialsInSecret)
}
