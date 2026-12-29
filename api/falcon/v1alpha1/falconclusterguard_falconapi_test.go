package v1alpha1

import (
	"reflect"
	"strings"
	"testing"

	"k8s.io/utils/ptr"
)

func TestFalconClusterGuardFalconAPI_API(t *testing.T) {
	// Catches: dropping the host override or CID, which select the API endpoint and customer.
	var nilAPI *FalconClusterGuardFalconAPI
	if got := nilAPI.API(); got != nil {
		t.Errorf("API() on nil = %+v, want nil", got)
	}

	fa := &FalconClusterGuardFalconAPI{CloudRegion: "us-1", CID: ptr.To("1234567890ABCDEF1234567890ABCDEF-12"), HostOverride: "api.example.com"}
	got := fa.API()
	if got.HostOverride != "api.example.com" || got.CloudRegion != "us-1" || got.CID == nil || *got.CID != *fa.CID {
		t.Errorf("API() = %+v, want region, CID and host override of the spec", got)
	}
	if got.ClientId != "" || got.ClientSecret != "" {
		t.Errorf("API() must not carry credentials, got %+v", got)
	}
	if cfg := got.ApiConfig("id", "secret"); cfg.Host() != "api.example.com" || cfg.ClientId != "id" {
		t.Errorf("ApiConfig().Host() = %q, want api.example.com", cfg.Host())
	}

	got.CloudRegion = "changed"
	if fa.CloudRegion != "us-1" {
		t.Error("API() must return a copy, not a pointer into the spec")
	}
}

func TestFalconClusterGuardFalconSensor_Sensor(t *testing.T) {
	// Catches: a field of the FCG sensor type that does not reach the shared sensor settings.
	in := FalconClusterGuardFalconSensor{
		CID: ptr.To("1234567890ABCDEF1234567890ABCDEF-12"), APD: ptr.To(true), APH: "proxy", APP: ptr.To(3128),
		Billing: "metered", Tags: []string{"a"}, Trace: "warn",
	}
	want := FalconSensor{CID: in.CID, APD: in.APD, APH: "proxy", APP: in.APP, Billing: "metered", Tags: []string{"a"}, Trace: "warn"}
	if got := in.Sensor(); !reflect.DeepEqual(got, want) {
		t.Errorf("Sensor() = %+v, want %+v", got, want)
	}
	if got := in.Sensor(); got.PToken != "" {
		t.Error("FalconClusterGuard has no provisioning token")
	}
}

func TestFalconClusterGuardHasNoInlineCredentialFields(t *testing.T) {
	// Catches: a credential field coming back onto an unreleased type that must never hold one.
	for _, typ := range []reflect.Type{
		reflect.TypeFor[FalconClusterGuardFalconAPI](),
		reflect.TypeFor[FalconClusterGuardFalconSensor](),
		reflect.TypeFor[FalconClusterGuardFalconOverrides](),
	} {
		for i := 0; i < typ.NumField(); i++ {
			tag := typ.Field(i).Tag.Get("json")
			for _, banned := range []string{"client_id", "client_secret", "provisioning_token"} {
				if strings.HasPrefix(tag, banned) {
					t.Errorf("%s has the field %q", typ.Name(), banned)
				}
			}
		}
	}
}
