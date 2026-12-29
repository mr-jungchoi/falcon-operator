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
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	types "k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
)

func (r *FalconContainerReconciler) reconcileRegistryCABundleConfigMap(ctx context.Context, log logr.Logger, falconContainer *falconv1alpha1.FalconContainer) (*corev1.ConfigMap, error) {
	return r.reconcileGenericConfigMap(registryCABundleConfigMapName, r.newCABundleConfigMap, ctx, log, falconContainer)
}

func (r *FalconContainerReconciler) reconcileConfigMap(ctx context.Context, log logr.Logger, falconContainer *falconv1alpha1.FalconContainer, cid string) (*corev1.ConfigMap, error) {
	return r.reconcileGenericConfigMap(injectorConfigMapName, func(ctx context.Context, log logr.Logger, fc *falconv1alpha1.FalconContainer) (*corev1.ConfigMap, error) {
		return r.newConfigMap(ctx, log, fc, cid)
	}, ctx, log, falconContainer)
}

// resolveCID returns the CID from the falconSecret Secret, falcon.cid or falcon_api.cid, and otherwise looks it up
// with the Falcon API using the client from the Secret.
func (r *FalconContainerReconciler) resolveCID(ctx context.Context, falconContainer *falconv1alpha1.FalconContainer, secretData *k8sutils.FalconSecretData) (string, error) {
	switch {
	case secretData != nil && secretData.CID != nil:
		return *secretData.CID, nil
	case falconContainer.Spec.Falcon.CID != nil:
		return *falconContainer.Spec.Falcon.CID, nil
	case falconContainer.Spec.FalconAPI != nil && falconContainer.Spec.FalconAPI.CID != nil:
		return *falconContainer.Spec.FalconAPI.CID, nil
	case secretData == nil:
		return "", nil
	}
	region := ""
	if falconContainer.Spec.FalconAPI != nil {
		region = falconContainer.Spec.FalconAPI.CloudRegion
	}
	cid, err := falcon_api.FalconCID(ctx, nil, secretData.APIConfig(region, ""))
	if err != nil {
		return "", fmt.Errorf("unable to determine Falcon customer ID (CID): %v", err)
	}
	return cid, nil
}

func (r *FalconContainerReconciler) reconcileGenericConfigMap(name string, genFunc func(context.Context, logr.Logger, *falconv1alpha1.FalconContainer) (*corev1.ConfigMap, error), ctx context.Context, log logr.Logger, falconContainer *falconv1alpha1.FalconContainer) (*corev1.ConfigMap, error) {
	configMap, err := genFunc(ctx, log, falconContainer)
	if err != nil {
		return configMap, fmt.Errorf("unable to render expected configmap: %v", err)
	}
	existingConfigMap := &corev1.ConfigMap{}
	err = common.GetNamespacedObject(ctx, r.Client, r.Reader, types.NamespacedName{Name: name, Namespace: falconContainer.Spec.InstallNamespace}, existingConfigMap)
	if err != nil {
		if errors.IsNotFound(err) {
			if err = ctrl.SetControllerReference(falconContainer, configMap, r.Scheme); err != nil {
				return &corev1.ConfigMap{}, fmt.Errorf("unable to set controller reference on config map %s: %v", configMap.ObjectMeta.Name, err)
			}
			return configMap, r.Create(ctx, log, falconContainer, configMap)
		}
		return &corev1.ConfigMap{}, fmt.Errorf("unable to query existing config map %s: %v", name, err)
	}
	if reflect.DeepEqual(configMap.Data, existingConfigMap.Data) {
		return existingConfigMap, nil
	}
	existingConfigMap.Data = configMap.Data
	return existingConfigMap, r.Update(ctx, log, falconContainer, existingConfigMap)

}

func (r *FalconContainerReconciler) newCABundleConfigMap(ctx context.Context, log logr.Logger, falconContainer *falconv1alpha1.FalconContainer) (*corev1.ConfigMap, error) {
	data := make(map[string]string)
	if falconContainer.Spec.Registry.TLS.CACertificate != "" {
		data["tls.crt"] = string(common.DecodeBase64Interface(falconContainer.Spec.Registry.TLS.CACertificate))

		return assets.SensorConfigMap(registryCABundleConfigMapName, falconContainer.Spec.InstallNamespace, common.FalconSidecarSensor, data), nil
	}
	return &corev1.ConfigMap{}, fmt.Errorf("unable to determine contents of Registry TLS CACertificate attribute")
}

func (r *FalconContainerReconciler) newConfigMap(ctx context.Context, log logr.Logger, falconContainer *falconv1alpha1.FalconContainer, cid string) (*corev1.ConfigMap, error) {
	data := common.MakeSensorEnvMap(falconContainer.Spec.Falcon)
	data["CP_NAMESPACE"] = falconContainer.Spec.InstallNamespace
	data["FALCON_INJECTOR_LISTEN_PORT"] = strconv.Itoa(int(*falconContainer.Spec.Injector.ListenPort))

	imageUri, err := r.imageUri(ctx, falconContainer)
	if err != nil {
		log.Error(err, "unable to determine falcon-container image URI")
	} else {
		data["FALCON_IMAGE"] = imageUri
	}

	data["FALCON_IMAGE_PULL_POLICY"] = string(falconContainer.Spec.Injector.ImagePullPolicy)

	data["FALCON_IMAGE_PULL_SECRET"] = falconContainer.Spec.Injector.ImagePullSecretName

	if falconContainer.Spec.Injector.DisableDefaultPodInjection {
		data["INJECTION_DEFAULT_DISABLED"] = "T"
	}

	if falconContainer.Spec.Injector.AlternateMountPath {
		data["FALCON_MOUNT_ENABLED"] = "T"
	}

	data["FALCONCTL_OPT_CID"] = cid

	if falconContainer.Spec.Injector.LogVolume != nil {
		vol, err := common.EncodeBase64Interface(*falconContainer.Spec.Injector.LogVolume)
		if err != nil {
			log.Error(err, "unable to base64 encode log volume")
		} else {
			data["FALCON_LOG_VOLUME"] = vol
		}
	}

	if falconContainer.Spec.Injector.SensorResources != nil {
		resources, err := common.EncodeBase64Interface(*falconContainer.Spec.Injector.SensorResources)
		if err != nil {
			log.Error(err, "unable to base64 encode falcon resources")
		} else {
			data["FALCON_RESOURCES"] = resources
		}
	}

	if falconContainer.Spec.Injector.AdditionalEnvironmentVariables != nil {
		for k, v := range *falconContainer.Spec.Injector.AdditionalEnvironmentVariables {
			// The provisioning token is read from the falconSecret Secret, never written to a ConfigMap.
			if strings.EqualFold(k, common.ProvisioningTokenEnv) {
				continue
			}
			data[strings.ToUpper(k)] = v
		}
	}

	// Configure AITap environment variables if token is provided or if using an existing secret
	if falconContainer.Spec.Injector.AITap.UseExistingSecret &&
		falconContainer.Spec.Injector.AITap.AidrSecretName != "" {
		secretName := falconContainer.Spec.Injector.AITap.SecretName()
		data["FALCON_AITAP_AIDR_SECRET_NAME"] = secretName

		if falconContainer.Spec.Injector.AITap.AidrCollectorBaseApiUrl != "" {
			data["FALCON_AITAP_AIDR_COLLECTOR_BASE_API_URL"] = falconContainer.Spec.Injector.AITap.AidrCollectorBaseApiUrl
		}

		if falconContainer.Spec.Injector.AITap.AllNamespaces {
			data["FALCON_AITAP_ALL_NAMESPACES"] = "true"
		}

		if len(falconContainer.Spec.Injector.AITap.Namespaces) > 0 {
			data["FALCON_AITAP_NAMESPACES"] = strings.Join(falconContainer.Spec.Injector.AITap.Namespaces, ",")
		}
	}

	return assets.SensorConfigMap(injectorConfigMapName, falconContainer.Spec.InstallNamespace, common.FalconSidecarSensor, data), nil
}
