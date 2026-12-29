package common

import (
	"strconv"
	"strings"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	corev1 "k8s.io/api/core/v1"
)

// MakeSensorEnvMap returns the sensor settings that are written to a ConfigMap. It never includes the provisioning
// token: workloads read that from the falconSecret Secret through SecretKeyRefEnv.
func MakeSensorEnvMap(falconSensor falconv1alpha1.FalconSensor) map[string]string {
	sensorConfig := make(map[string]string)
	proxy := NewProxyInfo()

	// Set proxy values from environment variables if they exist
	if proxy.Host() != "" {
		sensorConfig["FALCONCTL_OPT_APH"] = strings.TrimPrefix(proxy.Host(), "https://")
		sensorConfig["FALCONCTL_OPT_APH"] = strings.TrimPrefix(proxy.Host(), "http://")
	}
	if proxy.Port() != "" {
		sensorConfig["FALCONCTL_OPT_APP"] = proxy.Port()
	}

	// Set sensor values from CRD
	if falconSensor.APD != nil {
		sensorConfig["FALCONCTL_OPT_APD"] = strconv.FormatBool(*falconSensor.APD)
	}
	if falconSensor.APH != "" {
		sensorConfig["FALCONCTL_OPT_APH"] = falconSensor.APH
	}
	if falconSensor.APP != nil {
		sensorConfig["FALCONCTL_OPT_APP"] = strconv.Itoa(*falconSensor.APP)
	}
	if falconSensor.Billing != "" {
		sensorConfig["FALCONCTL_OPT_BILLING"] = falconSensor.Billing
	}
	if len(falconSensor.Tags) > 0 {
		sensorConfig["FALCONCTL_OPT_TAGS"] = strings.Join(falconSensor.Tags, ",")
	}
	if falconSensor.Trace != "" {
		sensorConfig["FALCONCTL_OPT_TRACE"] = falconSensor.Trace
	}

	return sensorConfig
}

const (
	// ProvisioningTokenEnv is the environment variable the sensor reads its provisioning token from.
	ProvisioningTokenEnv = "FALCONCTL_OPT_PROVISIONING_TOKEN"
	// FalconSecretVersionAnnotation is set on pod templates to the resourceVersion of the falconSecret Secret.
	FalconSecretVersionAnnotation = "falcon.crowdstrike.com/falcon-secret-version"

	falconSecretClientIDKey          = "falcon-client-id"
	falconSecretClientSecretKey      = "falcon-client-secret"
	falconSecretProvisioningTokenKey = "falcon-provisioning-token"
)

// SecretKeyRefEnv returns an environment variable that the pod reads from key of the named Secret in its own namespace.
func SecretKeyRefEnv(envName, secretName, key string, optional bool) corev1.EnvVar {
	return corev1.EnvVar{
		Name: envName,
		ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
				Key:                  key,
				Optional:             &optional,
			},
		},
	}
}

// ProvisioningTokenEnvVar returns the provisioning token variable for a sensor, read from the falconSecret Secret.
// The key is optional, so a Secret without a token starts the sensor without one.
func ProvisioningTokenEnvVar(secretName string) corev1.EnvVar {
	return SecretKeyRefEnv(ProvisioningTokenEnv, secretName, falconSecretProvisioningTokenKey, true)
}

// ImageAnalyzerAPIEnvVars returns AGENT_CLIENT_ID and AGENT_CLIENT_SECRET, read from the falconSecret Secret. Both keys
// are required: the Image Analyzer cannot run without the Falcon API client.
func ImageAnalyzerAPIEnvVars(secretName string) []corev1.EnvVar {
	return []corev1.EnvVar{
		SecretKeyRefEnv("AGENT_CLIENT_ID", secretName, falconSecretClientIDKey, false),
		SecretKeyRefEnv("AGENT_CLIENT_SECRET", secretName, falconSecretClientSecretKey, false),
	}
}
