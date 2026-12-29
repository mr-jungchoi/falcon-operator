package controllers

import (
	"context"
	"errors"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	k8sutils "github.com/crowdstrike/falcon-operator/internal/controller/common"
	falcon_api "github.com/crowdstrike/falcon-operator/pkg/falcon_api"
	"github.com/crowdstrike/gofalcon/falcon"
)

// apiConfig returns the gofalcon configuration for the Falcon API from the falconSecret Secret, or nil when the Secret
// has no client ID and secret. The values live only in the returned value, never on the resource.
func apiConfig(api *falconv1alpha1.FalconClusterGuardFalconAPI, d *k8sutils.FalconSecretData) *falcon.ApiConfig {
	region, host := "", ""
	if api != nil {
		region, host = api.CloudRegion, api.HostOverride
	}
	return d.APIConfig(region, host)
}

// sensorConfig returns the sensor settings the components read: the spec's, with the CID from the falconSecret Secret
// when it has one, which wins over falcon.cid. FalconClusterGuard has no provisioning token field: the pods read it
// from the Secret.
func sensorConfig(spec falconv1alpha1.FalconClusterGuardFalconSensor, d *k8sutils.FalconSecretData) falconv1alpha1.FalconSensor {
	sensor := spec.Sensor()
	if d != nil && d.CID != nil {
		sensor.CID = d.CID
	}
	return sensor
}

// resolveCID returns the CID from the falconSecret Secret, falcon.cid or falcon_api.cid in that order, and otherwise
// looks it up with the Falcon API.
func resolveCID(ctx context.Context, spec *falconv1alpha1.FalconClusterGuardSpec, d *k8sutils.FalconSecretData, cfg *falcon.ApiConfig) (string, error) {
	switch {
	case d != nil && d.CID != nil:
		return *d.CID, nil
	case spec.Falcon.CID != nil:
		return *spec.Falcon.CID, nil
	case spec.FalconAPI != nil && spec.FalconAPI.CID != nil:
		return *spec.FalconAPI.CID, nil
	case cfg == nil:
		return "", errors.New("cannot resolve CID: set falcon.cid, or enable falconSecret with falcon-client-id and falcon-client-secret to look it up")
	}
	return falcon_api.FalconCID(ctx, nil, cfg)
}

// needsAPI reports whether this reconcile must call the Falcon API: to look up the CID, to find the image and pull
// token for the CrowdStrike registry, or for the Image Analyzer, whose pod reads the API client.
func needsAPI(spec *falconv1alpha1.FalconClusterGuardSpec, d *k8sutils.FalconSecretData) bool {
	cidKnown := spec.Falcon.CID != nil || (spec.FalconAPI != nil && spec.FalconAPI.CID != nil) || d.CID != nil
	return !cidKnown || spec.Registry.Type == falconv1alpha1.RegistryTypeFalconClusterGuardCrowdStrike || spec.ImageAnalyzer.IsEnabled()
}
