package v1alpha1

import "fmt"

// FalconSecret names a Secret that you create and manage yourself. The operator and the Falcon pods read the
// Falcon credentials from it directly; the operator never copies them into the custom resource, a ConfigMap, or a
// Secret it manages.
//
// The Secret must be in the installNamespace of the resource, because pods can only read Secrets in their own
// namespace. Create the namespace and the Secret before you create the custom resource.
//
// The following keys are read from the Secret:
//
//	falcon-client-id          required when the operator needs the Falcon API
//	falcon-client-secret      required when the operator needs the Falcon API
//	falcon-cid                optional
//	falcon-provisioning-token optional
type FalconSecret struct {
	// Enable reading the Falcon credentials from a Secret that you manage.
	// +kubebuilder:default=false
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Falcon Secret Enabled",order=1
	Enabled bool `json:"enabled"`
	// Deprecated: the Secret is always read from installNamespace. When set, it must equal installNamespace.
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Falcon Secret Namespace",order=2
	Namespace string `json:"namespace,omitempty"`
	// SecretName of the Secret in installNamespace that holds the Falcon credentials.
	// +operator-sdk:csv:customresourcedefinitions:type=spec,displayName="Falcon Secret SecretName",order=3
	SecretName string `json:"secretName,omitempty"`
}

// NamespaceOrDefault returns the namespace the Secret is read from: Namespace when set, otherwise installNamespace.
func (fs FalconSecret) NamespaceOrDefault(installNamespace string) string {
	if fs.Namespace != "" {
		return fs.Namespace
	}
	return installNamespace
}

// CheckNamespace returns an error when falconSecret is enabled and names a namespace other than installNamespace.
func (fs FalconSecret) CheckNamespace(installNamespace string) error {
	if !fs.Enabled || fs.Namespace == "" || fs.Namespace == installNamespace {
		return nil
	}
	return fmt.Errorf("falconSecret.namespace %q is not the installNamespace %q; create the Secret %q in installNamespace %q and remove falconSecret.namespace",
		fs.Namespace, installNamespace, fs.SecretName, installNamespace)
}
