package common

import (
	"errors"
	"strings"
	"testing"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	testClientSecret = "super-secret-client-value"
	testToken        = "0123abcd"
)

func deprecationTestSensor(generation int64) *falconv1alpha1.FalconNodeSensor {
	return &falconv1alpha1.FalconNodeSensor{
		ObjectMeta: metav1.ObjectMeta{Name: "sensor", UID: types.UID("uid-1"), Generation: generation},
	}
}

// drain returns every event currently buffered on the fake recorder.
func drain(rec *events.FakeRecorder) []string {
	var got []string
	for {
		select {
		case e := <-rec.Events:
			got = append(got, e)
		default:
			return got
		}
	}
}

func TestInlineSecretFields(t *testing.T) {
	tests := []struct {
		name   string
		api    *falconv1alpha1.FalconAPI
		sensor *falconv1alpha1.FalconSensor
		want   []string
	}{
		{name: "nothing set", api: &falconv1alpha1.FalconAPI{CloudRegion: "us-1"}, sensor: &falconv1alpha1.FalconSensor{}},
		{name: "nil inputs"},
		{
			name: "client id and secret",
			api:  &falconv1alpha1.FalconAPI{ClientId: "id", ClientSecret: testClientSecret},
			want: []string{"spec.falcon_api.client_id", "spec.falcon_api.client_secret"},
		},
		{
			name:   "provisioning token",
			sensor: &falconv1alpha1.FalconSensor{PToken: testToken},
			want:   []string{"spec.falcon.provisioning_token"},
		},
		{
			name:   "all",
			api:    &falconv1alpha1.FalconAPI{ClientId: "id", ClientSecret: testClientSecret},
			sensor: &falconv1alpha1.FalconSensor{PToken: testToken},
			want:   []string{"spec.falcon_api.client_id", "spec.falcon_api.client_secret", "spec.falcon.provisioning_token"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := InlineSecretFields(tt.api, tt.sensor)
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("InlineSecretFields() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAITapInlineSecretFields(t *testing.T) {
	if got := AITapInlineSecretFields(falconv1alpha1.AITapSpec{UseExistingSecret: true}); len(got) != 0 {
		t.Errorf("AITapInlineSecretFields() with no token = %v, want none", got)
	}
	got := AITapInlineSecretFields(falconv1alpha1.AITapSpec{AidrCollectorApiToken: testToken})
	if len(got) != 1 || got[0] != "spec.injector.aitap.aidrCollectorApiToken" {
		t.Errorf("AITapInlineSecretFields() = %v, want the aidrCollectorApiToken path", got)
	}
}

func report(r *DeprecationReporter, rec events.EventRecorder, obj client.Object, fields []string) *DeprecatedFieldsError {
	return r.Report(logr.Discard(), rec, obj, fields)
}

func TestDeprecationReporter_ReturnsErrorNamingFieldsWithoutValues(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter
	obj := deprecationTestSensor(1)
	fields := InlineSecretFields(&falconv1alpha1.FalconAPI{ClientId: "id", ClientSecret: testClientSecret}, &falconv1alpha1.FalconSensor{PToken: testToken})

	err := report(&r, rec, obj, fields)

	if err == nil {
		t.Fatal("Report() = nil, want an error for an object with inline values")
	}
	want := "spec.falcon_api.client_id, spec.falcon_api.client_secret, spec.falcon.provisioning_token are no longer supported; use falconSecret instead. Remove the fields to resume reconciliation."
	if err.Error() != want || err.Message != want {
		t.Errorf("error = %q, Message = %q, want %q", err.Error(), err.Message, want)
	}
	for _, value := range []string{testClientSecret, testToken} {
		if strings.Contains(err.Error(), value) {
			t.Errorf("error %q contains the value %q", err.Error(), value)
		}
	}
	got := drain(rec)
	if len(got) != 1 {
		t.Fatalf("got %d events, want exactly 1: %v", len(got), got)
	}
	if want := "Warning DeprecatedFieldSet " + want; got[0] != want {
		t.Errorf("event = %q, want %q", got[0], want)
	}
}

func TestDeprecationReporter_SingleFieldUsesSingularWording(t *testing.T) {
	var r DeprecationReporter

	err := report(&r, nil, deprecationTestSensor(1), []string{"spec.falcon_api.client_secret"})

	want := "spec.falcon_api.client_secret is no longer supported; use falconSecret instead. Remove the field to resume reconciliation."
	if err == nil || err.Message != want {
		t.Errorf("Report() = %v, want message %q", err, want)
	}
}

func TestDeprecationReporter_AIDRTokenAdvisesUseExistingSecret(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter

	err := report(&r, rec, deprecationTestSensor(1), []string{"spec.injector.aitap.aidrCollectorApiToken"})

	want := "spec.injector.aitap.aidrCollectorApiToken is no longer supported; use aitap.useExistingSecret with aitap.aidrSecretName instead. Remove the field to resume reconciliation."
	if err == nil || err.Message != want {
		t.Fatalf("Report() = %v, want message %q", err, want)
	}
	if strings.Contains(err.Message, "use falconSecret") {
		t.Errorf("message %q advises falconSecret for the AI-DR token", err.Message)
	}
}

func TestDeprecationReporter_MixedFieldsAdviseBothReplacements(t *testing.T) {
	var r DeprecationReporter

	err := report(&r, nil, deprecationTestSensor(1), []string{"spec.falcon_api.client_id", "spec.injector.aitap.aidrCollectorApiToken"})

	if err == nil || !strings.Contains(err.Message, "use falconSecret and aitap.useExistingSecret with aitap.aidrSecretName instead") {
		t.Errorf("Report() = %v, want both replacements advised", err)
	}
}

func TestDeprecationReporter_NoFieldsNoErrorNoEvent(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter

	if err := report(&r, rec, deprecationTestSensor(1), nil); err != nil {
		t.Errorf("Report() = %v for an object without inline values, want nil", err)
	}
	if got := drain(rec); len(got) != 0 {
		t.Errorf("got events %v for an object without inline values, want none", got)
	}
}

func TestDeprecationReporter_EveryReportReturnsErrorButEventOncePerGeneration(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter
	fields := []string{"spec.falcon_api.client_secret"}

	for i := range 3 {
		if err := report(&r, rec, deprecationTestSensor(3), fields); err == nil {
			t.Errorf("report %d: Report() = nil, want an error on every reconcile", i)
		}
	}

	if got := drain(rec); len(got) != 1 {
		t.Errorf("got %d events for three reconciles of the same generation, want 1: %v", len(got), got)
	}
}

func TestDeprecationReporter_NewGenerationEmitsAgain(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter
	fields := []string{"spec.falcon_api.client_secret"}

	report(&r, rec, deprecationTestSensor(3), fields)
	report(&r, rec, deprecationTestSensor(4), fields)

	if got := drain(rec); len(got) != 2 {
		t.Errorf("got %d events across two generations, want 2: %v", len(got), got)
	}
}

func TestDeprecationReporter_TracksObjectsByUID(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter
	fields := []string{"spec.falcon_api.client_secret"}
	other := deprecationTestSensor(1)
	other.UID = "uid-2"

	report(&r, rec, deprecationTestSensor(1), fields)
	report(&r, rec, other, fields)

	if got := drain(rec); len(got) != 2 {
		t.Errorf("got %d events for two distinct objects at the same generation, want 2: %v", len(got), got)
	}
}

func TestDeprecationReporter_NilRecorderStillReturnsError(t *testing.T) {
	var r DeprecationReporter
	if err := report(&r, nil, deprecationTestSensor(1), []string{"spec.falcon_api.client_secret"}); err == nil {
		t.Error("Report() = nil with a nil recorder, want the error")
	}
}

func TestDeprecationReporter_LogsOncePerGeneration(t *testing.T) {
	var lines []string
	log := funcr.New(func(prefix, args string) { lines = append(lines, args) }, funcr.Options{})
	var r DeprecationReporter
	fields := []string{"spec.falcon_api.client_secret"}

	r.Report(log, nil, deprecationTestSensor(1), fields)
	r.Report(log, nil, deprecationTestSensor(1), fields)
	r.Report(log, nil, deprecationTestSensor(2), fields)

	if len(lines) != 2 {
		t.Fatalf("got %d log lines for two generations, want 2: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "no longer supported") || !strings.Contains(lines[0], "spec.falcon_api.client_secret") {
		t.Errorf("log line %q does not name the field", lines[0])
	}
}

func TestDeprecationReporter_IgnoresObjectsBeingDeleted(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter
	obj := deprecationTestSensor(1)
	now := metav1.Now()
	obj.DeletionTimestamp = &now

	if err := report(&r, rec, obj, []string{"spec.falcon_api.client_secret"}); err != nil {
		t.Errorf("Report() = %v for an object being deleted, want nil so deletion proceeds", err)
	}
	if got := drain(rec); len(got) != 0 {
		t.Errorf("got events %v for an object being deleted, want none", got)
	}
}

func TestDeprecationReporter_SkipsObjectsControlledByFalconDeployment(t *testing.T) {
	rec := events.NewFakeRecorder(10)
	var r DeprecationReporter
	obj := deprecationTestSensor(1)
	obj.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: falconv1alpha1.GroupVersion.String(),
		Kind:       "FalconDeployment",
		Name:       "deployment",
		UID:        "owner-uid",
		Controller: ptr.To(true),
	}}

	if err := report(&r, rec, obj, []string{"spec.falcon_api.client_secret"}); err != nil {
		t.Errorf("Report() = %v for a FalconDeployment-owned object, want nil", err)
	}
	if got := drain(rec); len(got) != 0 {
		t.Errorf("got events %v for a FalconDeployment-owned object, want none", got)
	}
}

func TestDeprecationReporter_ReportsWhenControlledBySomethingElse(t *testing.T) {
	var r DeprecationReporter
	obj := deprecationTestSensor(1)
	obj.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "example.com/v1",
		Kind:       "FalconDeployment",
		Name:       "impostor",
		UID:        "owner-uid",
		Controller: ptr.To(true),
	}}

	if err := report(&r, nil, obj, []string{"spec.falcon_api.client_secret"}); err == nil {
		t.Error("Report() = nil for an object controlled by a foreign FalconDeployment kind, want an error")
	}
}

func TestDeprecatedFieldsError_IsTerminal(t *testing.T) {
	var r DeprecationReporter
	err := report(&r, nil, deprecationTestSensor(1), []string{"spec.falcon_api.client_secret"})

	if !errors.Is(reconcile.TerminalError(err), reconcile.TerminalError(nil)) {
		t.Error("a terminal error wrapping the report must be recognised as terminal")
	}
	var target *DeprecatedFieldsError
	if !errors.As(reconcile.TerminalError(err), &target) || len(target.Fields) != 1 {
		t.Errorf("the report cannot be recovered from the terminal error: %v", target)
	}
}

func TestFalconDeploymentInlineSecretFields(t *testing.T) {
	t.Run("none set", func(t *testing.T) {
		if got := FalconDeploymentInlineSecretFields(&falconv1alpha1.FalconDeploymentSpec{}); len(got) != 0 {
			t.Errorf("FalconDeploymentInlineSecretFields() = %v, want none", got)
		}
	})

	t.Run("every location is named with its full path", func(t *testing.T) {
		api := &falconv1alpha1.FalconAPI{ClientId: "id", ClientSecret: testClientSecret}
		spec := &falconv1alpha1.FalconDeploymentSpec{FalconAPI: api}
		spec.FalconAdmission.FalconAPI = api
		spec.FalconAdmission.Falcon.PToken = testToken
		spec.FalconNodeSensor.FalconAPI = api
		spec.FalconNodeSensor.Falcon.PToken = testToken
		spec.FalconImageAnalyzer.FalconAPI = api
		spec.FalconContainerSensor.FalconAPI = api
		spec.FalconContainerSensor.Falcon.PToken = testToken
		spec.FalconContainerSensor.Injector.AITap.AidrCollectorApiToken = "aidr-token"

		want := []string{
			"spec.falcon_api.client_id",
			"spec.falcon_api.client_secret",
			"spec.falconAdmission.falcon_api.client_id",
			"spec.falconAdmission.falcon_api.client_secret",
			"spec.falconAdmission.falcon.provisioning_token",
			"spec.falconNodeSensor.falcon_api.client_id",
			"spec.falconNodeSensor.falcon_api.client_secret",
			"spec.falconNodeSensor.falcon.provisioning_token",
			"spec.falconImageAnalyzer.falcon_api.client_id",
			"spec.falconImageAnalyzer.falcon_api.client_secret",
			"spec.falconContainerSensor.falcon_api.client_id",
			"spec.falconContainerSensor.falcon_api.client_secret",
			"spec.falconContainerSensor.falcon.provisioning_token",
			"spec.falconContainerSensor.injector.aitap.aidrCollectorApiToken",
		}
		got := FalconDeploymentInlineSecretFields(spec)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("FalconDeploymentInlineSecretFields() =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		for _, f := range got {
			if strings.Contains(f, testClientSecret) || strings.Contains(f, testToken) {
				t.Errorf("field %q contains a secret value", f)
			}
		}
	})
}
