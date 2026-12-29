package components

import (
	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	k8sutils "github.com/crowdstrike/falcon-operator/internal/controller/common"
	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// BaseConfig holds fields common to all sensor sub-reconcilers.
type BaseConfig struct {
	Request ctrl.Request
	Owner   client.Object
	// Generation is the Owner generation the config was built from, recorded as the ObservedGeneration of every
	// condition. Status writes re-fetch Owner, so Owner.GetGeneration() can belong to a spec this reconcile never saw.
	Generation       int64
	Status           *falconv1alpha1.FalconCRStatus
	InstallNamespace string
	Image            string
	ImagePullPolicy  corev1.PullPolicy
	ImagePullSecrets []corev1.LocalObjectReference
	Cid              string
	ClusterName      *string
	Falcon           falconv1alpha1.FalconSensor
	// FalconSecret describes the falconSecret Secret the pods read their credentials from. It holds the Secret name
	// and resourceVersion, and the values only for the operator's own API calls; it is nil when falconSecret is off.
	FalconSecret         *k8sutils.FalconSecretData
	OpenShift            bool
	CertManager          falconv1alpha1.FalconClusterGuardCertManager
	CertManagerInstalled bool
}

// UseCertManager reports whether cert-manager issues the certificates: it is enabled in the spec and installed.
func (b BaseConfig) UseCertManager() bool {
	return b.CertManagerInstalled && b.CertManager.IsEnabled()
}
