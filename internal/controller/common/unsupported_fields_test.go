package common

import (
	"context"
	"errors"
	"testing"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

func TestInlineSecretFields(t *testing.T) {
	// Catches: missing a field, or reporting one that is empty.
	assert.Empty(t, InlineSecretFields(nil, nil))
	assert.Empty(t, InlineSecretFields(&falconv1alpha1.FalconAPI{CloudRegion: "us-1"}, &falconv1alpha1.FalconSensor{}))
	got := InlineSecretFields(&falconv1alpha1.FalconAPI{ClientId: "x", ClientSecret: "y"}, &falconv1alpha1.FalconSensor{PToken: "0123abcd"})
	assert.Equal(t, []string{"spec.falcon_api.client_id", "spec.falcon_api.client_secret", "spec.falcon.provisioning_token"}, got)
}

func TestAITapInlineSecretFields(t *testing.T) {
	assert.Empty(t, AITapInlineSecretFields(falconv1alpha1.AITapSpec{}))
	assert.Equal(t, []string{"spec.injector.aitap.aidrCollectorApiToken"}, AITapInlineSecretFields(falconv1alpha1.AITapSpec{AidrCollectorApiToken: "t"}))
}

func TestFalconDeploymentInlineSecretFields(t *testing.T) {
	// Catches: skipping the child sections, which the FalconDeployment reports for its children.
	spec := &falconv1alpha1.FalconDeploymentSpec{FalconAPI: &falconv1alpha1.FalconAPI{ClientId: "x"}}
	spec.FalconNodeSensor.Falcon.PToken = "0123abcd"
	spec.FalconAdmission.Falcon.PToken = "0123abcd"
	spec.FalconContainerSensor.Injector.AITap.AidrCollectorApiToken = "t"
	spec.FalconImageAnalyzer.FalconAPI = &falconv1alpha1.FalconAPI{ClientSecret: "s"}
	got := FalconDeploymentInlineSecretFields(spec)
	assert.Contains(t, got, "spec.falcon_api.client_id")
	assert.Contains(t, got, "spec.falconNodeSensor.falcon.provisioning_token")
	assert.Contains(t, got, "spec.falconAdmission.falcon.provisioning_token")
	assert.Contains(t, got, "spec.falconContainerSensor.injector.aitap.aidrCollectorApiToken")
	assert.Contains(t, got, "spec.falconImageAnalyzer.falcon_api.client_secret")
}

func TestUnsupportedFieldsReporter(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, falconv1alpha1.AddToScheme(scheme))
	cr := &falconv1alpha1.FalconAdmission{ObjectMeta: metav1.ObjectMeta{Name: "falcon-kac", UID: "u1", Generation: 1}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cr).WithStatusSubresource(cr).Build()
	rec := events.NewFakeRecorder(10)
	var rep UnsupportedFieldsReporter
	fields := []string{"spec.falcon_api.client_id", "spec.falcon_api.client_secret"}

	err := rep.Check(ctx, c, log.Log, rec, cr, &cr.Status.Conditions, fields)
	// Catches: a plain error, which controller-runtime would retry with backoff forever.
	require.True(t, errors.Is(err, reconcile.TerminalError(nil)))
	assert.Contains(t, err.Error(), "spec.falcon_api.client_id")
	assert.Contains(t, err.Error(), "falcon-client-id")
	assert.Contains(t, err.Error(), "falconSecret")

	cond := meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
	require.NotNil(t, cond)
	assert.Equal(t, falconv1alpha1.ReasonUnsupportedField, cond.Reason)

	// Catches: an event on every reconcile instead of once per generation.
	_ = rep.Check(ctx, c, log.Log, rec, cr, &cr.Status.Conditions, fields)
	assert.Len(t, rec.Events, 1)

	// A new generation reports again.
	cr.Generation = 2
	_ = rep.Check(ctx, c, log.Log, rec, cr, &cr.Status.Conditions, fields)
	assert.Len(t, rec.Events, 2)

	// Catches: a condition that outlives the fields.
	require.NoError(t, rep.Check(ctx, c, log.Log, rec, cr, &cr.Status.Conditions, nil))
	assert.Nil(t, meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed))
}

func TestUnsupportedFieldsReporter_SkipsDeletingAndControlled(t *testing.T) {
	// Catches: blocking deletion, and double reporting for children a FalconDeployment reports for.
	ctx := context.Background()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, falconv1alpha1.AddToScheme(scheme))
	now := metav1.Now()
	deleting := &falconv1alpha1.FalconAdmission{ObjectMeta: metav1.ObjectMeta{Name: "a", UID: "u1", DeletionTimestamp: &now, Finalizers: []string{"x"}}}
	owned := &falconv1alpha1.FalconAdmission{ObjectMeta: metav1.ObjectMeta{Name: "b", UID: "u2", OwnerReferences: []metav1.OwnerReference{
		{APIVersion: falconv1alpha1.GroupVersion.String(), Kind: "FalconDeployment", Name: "d", UID: "d1", Controller: ptr.To(true)}}}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(deleting, owned).WithStatusSubresource(deleting, owned).Build()
	rec := events.NewFakeRecorder(10)
	var rep UnsupportedFieldsReporter
	fields := []string{"spec.falcon_api.client_id"}
	assert.NoError(t, rep.Check(ctx, c, log.Log, rec, deleting, &deleting.Status.Conditions, fields))
	assert.NoError(t, rep.Check(ctx, c, log.Log, rec, owned, &owned.Status.Conditions, fields))
	assert.Empty(t, rec.Events)
}
