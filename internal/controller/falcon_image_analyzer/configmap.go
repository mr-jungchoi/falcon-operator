package falcon

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/controller/assets"
	k8sutils "github.com/crowdstrike/falcon-operator/internal/controller/common"
	"github.com/crowdstrike/falcon-operator/pkg/common"
	"github.com/crowdstrike/falcon-operator/pkg/falcon_api"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	types "k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
)

const (
	isKubernetes            = "true"
	agentRunmode            = "watcher"
	agentMaxConsumerThreads = "1"
)

func (r *FalconImageAnalyzerReconciler) reconcileConfigMap(ctx context.Context, req ctrl.Request, log logr.Logger, falconImageAnalyzer *falconv1alpha1.FalconImageAnalyzer, cid string) (bool, error) {
	return r.reconcileGenericConfigMap(falconImageAnalyzer.Name+"-config", func(ctx context.Context, name string, fia *falconv1alpha1.FalconImageAnalyzer) (*corev1.ConfigMap, error) {
		return r.newConfigMap(ctx, name, fia, cid)
	}, ctx, req, log, falconImageAnalyzer)
}

// resolveCID returns the CID from the falconSecret Secret or falcon_api.cid, and otherwise looks it up with the Falcon
// API using the client from the Secret.
func (r *FalconImageAnalyzerReconciler) resolveCID(ctx context.Context, falconImageAnalyzer *falconv1alpha1.FalconImageAnalyzer, secretData *k8sutils.FalconSecretData) (string, error) {
	switch {
	case secretData != nil && secretData.CID != nil:
		return *secretData.CID, nil
	case falconImageAnalyzer.Spec.FalconAPI != nil && falconImageAnalyzer.Spec.FalconAPI.CID != nil:
		return *falconImageAnalyzer.Spec.FalconAPI.CID, nil
	case falconImageAnalyzer.Spec.FalconAPI == nil:
		return "", nil
	}
	return falcon_api.FalconCID(ctx, nil, secretData.APIConfig(falconImageAnalyzer.Spec.FalconAPI.CloudRegion, ""))
}

func (r *FalconImageAnalyzerReconciler) reconcileGenericConfigMap(name string, genFunc func(context.Context, string, *falconv1alpha1.FalconImageAnalyzer) (*corev1.ConfigMap, error), ctx context.Context, req ctrl.Request, log logr.Logger, falconImageAnalyzer *falconv1alpha1.FalconImageAnalyzer) (bool, error) {
	cm, err := genFunc(ctx, name, falconImageAnalyzer)
	if err != nil {
		return false, err
	}

	existingCM := &corev1.ConfigMap{}
	err = common.GetNamespacedObject(ctx, r.Client, r.Reader, types.NamespacedName{Name: name, Namespace: falconImageAnalyzer.Spec.InstallNamespace}, existingCM)
	if err != nil && apierrors.IsNotFound(err) {
		err = k8sutils.Create(r.Client, r.Scheme, ctx, req, log, falconImageAnalyzer, &falconImageAnalyzer.Status, cm)
		if err != nil {
			return false, err
		}

		return false, nil
	} else if err != nil {
		log.Error(err, "Failed to get FalconImageAnalyzer ConfigMap")
		return false, err
	}

	if !reflect.DeepEqual(cm.Data, existingCM.Data) {
		existingCM.Data = cm.Data
		// Update names the kind in the condition it writes, so the object must carry its kind.
		existingCM.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ConfigMap"))
		if err := k8sutils.Update(r.Client, ctx, req, log, falconImageAnalyzer, &falconImageAnalyzer.Status, existingCM); err != nil {
			return false, err
		}
		return true, nil
	}

	return false, nil

}

func (r *FalconImageAnalyzerReconciler) newConfigMap(ctx context.Context, name string, falconImageAnalyzer *falconv1alpha1.FalconImageAnalyzer, cid string) (*corev1.ConfigMap, error) {
	data := map[string]string{}

	// AGENT_HELM_VERSION must be set to >= 1.1.17 for latest IAR features
	data["AGENT_HELM_VERSION"] = "1.1.17"

	// The API client is read by the pod from the falconSecret Secret, so it is not written here.
	if fa := falconImageAnalyzer.Spec.FalconAPI; fa != nil {
		// cloud region is required
		data["AGENT_REGION"] = falcon.Cloud(fa.CloudRegion).String()
	}

	if falconImageAnalyzer.Spec.ImageAnalyzerConfig.ClusterName != "" {
		data["AGENT_CLUSTER_NAME"] = falconImageAnalyzer.Spec.ImageAnalyzerConfig.ClusterName
	}

	if len(falconImageAnalyzer.Spec.ImageAnalyzerConfig.RegistryConfig.Credentials) > 0 {
		for _, v := range falconImageAnalyzer.Spec.ImageAnalyzerConfig.RegistryConfig.Credentials {
			data["AGENT_REGISTRY_CREDENTIALS"] = fmt.Sprintf("%s:%s", v.Namespace, v.SecretName)
		}
	}

	if len(falconImageAnalyzer.Spec.ImageAnalyzerConfig.Exclusions.Namespaces) > 0 {
		data["AGENT_NAMESPACE_EXCLUSIONS"] = strings.Join(falconImageAnalyzer.Spec.ImageAnalyzerConfig.Exclusions.Namespaces, ",")
	}

	if len(falconImageAnalyzer.Spec.ImageAnalyzerConfig.Exclusions.Registries) > 0 {
		data["AGENT_REGISTRY_EXCLUSIONS"] = strings.Join(falconImageAnalyzer.Spec.ImageAnalyzerConfig.Exclusions.Registries, ",")
	}

	if len(falconImageAnalyzer.Spec.ImageAnalyzerConfig.Exclusions.ImageNames) > 0 {
		data["AGENT_IMAGE_EXCLUSIONS"] = strings.Join(falconImageAnalyzer.Spec.ImageAnalyzerConfig.Exclusions.ImageNames, ",")
	}

	data["AGENT_DEBUG"] = strconv.FormatBool(falconImageAnalyzer.Spec.ImageAnalyzerConfig.EnableDebug)

	data["LOG_VERBOSITY"] = falconImageAnalyzer.Spec.ImageAnalyzerConfig.LogVerbosity

	// Registry auto-discovery configuration
	data["SECRETS_AUTODISCOVER_ENABLED"] = strconv.FormatBool(falconImageAnalyzer.Spec.ImageAnalyzerConfig.RegistryConfig.AutoDiscoverCredentials)

	data["IAR_AGENT_SERVICE_PORT"] = strconv.Itoa(int(falconImageAnalyzer.Spec.ImageAnalyzerConfig.IARAgentService.Port))

	if falconImageAnalyzer.Spec.ImageAnalyzerConfig.KAC.Namespace != "" {
		data["__CS_KAC_NAMESPACE"] = falconImageAnalyzer.Spec.ImageAnalyzerConfig.KAC.Namespace
	}

	data["IS_KUBERNETES"] = isKubernetes
	data["AGENT_CID"] = cid
	data["AGENT_RUNMODE"] = agentRunmode
	data["AGENT_MAX_CONSUMER_THREADS"] = agentMaxConsumerThreads
	data["AGENT_TEMP_MOUNT_SIZE"] = "20Gi"
	if falconImageAnalyzer.Spec.ImageAnalyzerConfig.VolumeSizeLimit != "" {
		data["AGENT_TEMP_MOUNT_SIZE"] = falconImageAnalyzer.Spec.ImageAnalyzerConfig.VolumeSizeLimit
	}

	return assets.SensorConfigMap(name, falconImageAnalyzer.Spec.InstallNamespace, common.FalconImageAnalyzer, data), nil
}
