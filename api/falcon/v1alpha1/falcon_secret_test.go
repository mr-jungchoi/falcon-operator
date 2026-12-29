package v1alpha1

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFalconSecret_NamespaceOrDefault(t *testing.T) {
	// Catches: ignoring installNamespace when namespace is unset, which would look in the wrong namespace.
	assert.Equal(t, "falcon-system", FalconSecret{Enabled: true, SecretName: "s"}.NamespaceOrDefault("falcon-system"))
	assert.Equal(t, "falcon-system", FalconSecret{Enabled: true, Namespace: "falcon-system", SecretName: "s"}.NamespaceOrDefault("falcon-system"))
}

func TestFalconSecret_CheckNamespace(t *testing.T) {
	// Catches: accepting a Secret namespace other than installNamespace, which pods could not read.
	assert.NoError(t, FalconSecret{Enabled: true, SecretName: "s"}.CheckNamespace("falcon-system"))
	assert.NoError(t, FalconSecret{Enabled: true, Namespace: "falcon-system", SecretName: "s"}.CheckNamespace("falcon-system"))
	assert.NoError(t, FalconSecret{Enabled: false, Namespace: "other"}.CheckNamespace("falcon-system"), "disabled falconSecret is not checked")

	err := FalconSecret{Enabled: true, Namespace: "falcon-secrets", SecretName: "s"}.CheckNamespace("falcon-system")
	assert.Error(t, err)
	// Both namespaces are named so the user knows where to create the Secret.
	assert.Contains(t, err.Error(), "falcon-secrets")
	assert.Contains(t, err.Error(), "falcon-system")
	assert.Contains(t, err.Error(), "installNamespace")
	for _, banned := range []string{"plain", "insecure", "exposed", "leak", "sensitive"} {
		assert.NotContains(t, strings.ToLower(err.Error()), banned)
	}
}
