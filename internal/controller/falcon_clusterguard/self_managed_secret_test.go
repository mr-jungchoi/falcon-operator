package controllers

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/pkg/common"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	fcgSecretName   = "falcon-creds"
	fcgClientID     = "fcg-client-id-value"
	fcgClientSecret = "fcg-client-secret-value"
	fcgToken        = "1a2b3c4d"
)

func fcgSecret(data map[string]string) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: fcgSecretName, Namespace: cmNamespace}, Data: map[string][]byte{}}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	return s
}

func fullFCGSecret() *corev1.Secret {
	return fcgSecret(map[string]string{"falcon-client-id": fcgClientID, "falcon-client-secret": fcgClientSecret,
		"falcon-provisioning-token": fcgToken, "falcon-cid": firstCID})
}

func nodeDaemonSet(t *testing.T, c client.Client) *appsv1.DaemonSet {
	t.Helper()
	ds := &appsv1.DaemonSet{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: common.ClusterGuardNodeSensorDaemonSetName, Namespace: cmNamespace}, ds); err != nil {
		t.Fatal(err)
	}
	return ds
}

func tokenRefOf(c corev1.Container) *corev1.SecretKeySelector {
	for _, e := range c.Env {
		if e.Name == "FALCONCTL_OPT_PROVISIONING_TOKEN" && e.ValueFrom != nil {
			return e.ValueFrom.SecretKeyRef
		}
	}
	return nil
}

func withFalconSecret(s *falconv1alpha1.FalconClusterGuardSpec) {
	s.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, SecretName: fcgSecretName}
}

func TestSecret_NodeSensorReadsTheUserSecretAndConfigMapHasNoCredential(t *testing.T) {
	// Catches: the token staying in the ConfigMap, or the pod not referencing the user's Secret.
	r, c := newNodeSensorOnlyReconciler(t, withFalconSecret, fullFCGSecret())
	reconcileFCG(t, r, c)

	ds := nodeDaemonSet(t, c)
	ref := tokenRefOf(ds.Spec.Template.Spec.Containers[0])
	if ref == nil || ref.Name != fcgSecretName || ref.Key != "falcon-provisioning-token" || ref.Optional == nil || !*ref.Optional {
		t.Fatalf("token env ref = %+v, want falcon-provisioning-token of %s, optional", ref, fcgSecretName)
	}

	stored := &corev1.Secret{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: fcgSecretName, Namespace: cmNamespace}, stored); err != nil {
		t.Fatal(err)
	}
	if got := ds.Spec.Template.Annotations[common.FalconSecretVersionAnnotation]; got != stored.ResourceVersion {
		t.Errorf("annotation = %q, want the Secret resourceVersion %q", got, stored.ResourceVersion)
	}

	cm := &corev1.ConfigMap{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: common.ClusterGuardNodeSensorConfigMapName, Namespace: cmNamespace}, cm); err != nil {
		t.Fatal(err)
	}
	if _, ok := cm.Data["FALCONCTL_OPT_PROVISIONING_TOKEN"]; ok {
		t.Error("the ConfigMap must not hold the provisioning token")
	}
	for k, v := range cm.Data {
		if v == fcgToken || v == fcgClientSecret || v == fcgClientID {
			t.Errorf("ConfigMap key %s holds a credential value", k)
		}
	}
}

func TestSecret_RotationRollsTheDaemonSetOnlyWhenTheSecretChanges(t *testing.T) {
	// Catches: no rollout on rotation, and a rollout on every reconcile.
	secret := fullFCGSecret()
	r, c := newNodeSensorOnlyReconciler(t, withFalconSecret, secret)
	reconcileFCG(t, r, c)
	before := nodeDaemonSet(t, c)
	version := before.Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
	if version == "" {
		t.Fatal("no version annotation")
	}

	reconcileFCG(t, r, c)
	if again := nodeDaemonSet(t, c); again.Generation != before.Generation {
		t.Errorf("generation %d -> %d with the Secret unchanged", before.Generation, again.Generation)
	}

	stored := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(secret), stored); err != nil {
		t.Fatal(err)
	}
	stored.Data["falcon-provisioning-token"] = []byte("ffff0000")
	if err := c.Update(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	reconcileFCG(t, r, c)
	after := nodeDaemonSet(t, c).Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
	if after == version || after != stored.ResourceVersion {
		t.Errorf("annotation = %q, want the new resourceVersion %q (was %q)", after, stored.ResourceVersion, version)
	}
}

func TestSecret_UpdatesADaemonSetAnOlderOperatorCreatedInPlace(t *testing.T) {
	// Catches: the sensor reading its token from the ConfigMap after an upgrade.
	r, c := newNodeSensorOnlyReconciler(t, withFalconSecret, fullFCGSecret())
	reconcileFCG(t, r, c)
	ds := nodeDaemonSet(t, c)
	var kept []corev1.EnvVar
	for _, e := range ds.Spec.Template.Spec.Containers[0].Env {
		if e.Name != "FALCONCTL_OPT_PROVISIONING_TOKEN" {
			kept = append(kept, e)
		}
	}
	ds.Spec.Template.Spec.Containers[0].Env = kept
	delete(ds.Spec.Template.Annotations, common.FalconSecretVersionAnnotation)
	if err := c.Update(context.Background(), ds); err != nil {
		t.Fatal(err)
	}

	reconcileFCG(t, r, c)

	got := nodeDaemonSet(t, c)
	if tokenRefOf(got.Spec.Template.Spec.Containers[0]) == nil {
		t.Error("the token reference was not restored")
	}
	if _, ok := got.Spec.Template.Annotations[common.FalconSecretVersionAnnotation]; !ok {
		t.Error("the version annotation was not restored")
	}
}

func TestSecret_MissingSecretStopsBeforeAnyWorkloadAndRecordsTheCause(t *testing.T) {
	// Catches: a DaemonSet whose pods cannot start, and an error that is retried with backoff.
	r, c := newNodeSensorOnlyReconciler(t, withFalconSecret)
	rec := events.NewFakeRecorder(10)
	r.Recorder = rec
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "test-fcg"}}); err != nil {
		t.Fatalf("Reconcile() error = %v, want none: the Secret watch retries", err)
	}
	err := c.Get(context.Background(), types.NamespacedName{Name: common.ClusterGuardNodeSensorDaemonSetName, Namespace: cmNamespace}, &appsv1.DaemonSet{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("DaemonSet exists, err = %v", err)
	}
	fcg := &falconv1alpha1.FalconClusterGuard{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: "test-fcg"}, fcg); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(fcg.Status.Conditions, falconv1alpha1.ConditionFailed)
	if cond == nil || cond.Reason != falconv1alpha1.ReasonFalconSecretNotFound || !strings.Contains(cond.Message, fcgSecretName) || !strings.Contains(cond.Message, cmNamespace) {
		t.Errorf("condition = %+v, want FalconSecretNotFound naming the Secret and namespace", cond)
	}
	if len(rec.Events) != 1 {
		t.Errorf("events = %d, want 1", len(rec.Events))
	}
}

func TestSecret_NamespaceOtherThanInstallNamespaceIsReported(t *testing.T) {
	r, c := newNodeSensorOnlyReconciler(t, func(s *falconv1alpha1.FalconClusterGuardSpec) {
		s.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, SecretName: fcgSecretName, Namespace: "elsewhere"}
	}, fullFCGSecret())
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "test-fcg"}}); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	fcg := &falconv1alpha1.FalconClusterGuard{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: "test-fcg"}, fcg); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(fcg.Status.Conditions, falconv1alpha1.ConditionFailed)
	if cond == nil || cond.Reason != falconv1alpha1.ReasonFalconSecretNamespace || !strings.Contains(cond.Message, "elsewhere") || !strings.Contains(cond.Message, cmNamespace) {
		t.Errorf("condition = %+v, want FalconSecretNamespace naming both namespaces", cond)
	}
}

func TestSecret_NoCredentialIsStoredOnTheFalconClusterGuard(t *testing.T) {
	r, c := newNodeSensorOnlyReconciler(t, withFalconSecret, fullFCGSecret())
	reconcileFCG(t, r, c)
	_, fcg := reconcileFCG(t, r, c)
	raw, err := json.Marshal(fcg)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{fcgClientID, fcgClientSecret, fcgToken} {
		if strings.Contains(string(raw), v) {
			t.Errorf("the stored resource contains a credential value")
		}
	}
}

func TestSecret_CIDFromTheSecretWinsOverTheSpec(t *testing.T) {
	r, c := newNodeSensorOnlyReconciler(t, func(s *falconv1alpha1.FalconClusterGuardSpec) {
		withFalconSecret(s)
		s.Falcon.CID = ptr.To(secondCID)
	}, fullFCGSecret())
	reconcileFCG(t, r, c)
	if got := sensorCID(t, c); got != firstCID {
		t.Errorf("CID = %q, want %q from the Secret", got, firstCID)
	}
}

func TestSecret_OnlyThePerComponentOverrideChangesTheNodeSensorTrace(t *testing.T) {
	r, c := newNodeSensorOnlyReconciler(t, func(s *falconv1alpha1.FalconClusterGuardSpec) {
		withFalconSecret(s)
		s.NodeSensor.Falcon = falconv1alpha1.FalconClusterGuardFalconOverrides{Trace: "debug"}
	}, fullFCGSecret())
	reconcileFCG(t, r, c)
	cm := &corev1.ConfigMap{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: common.ClusterGuardNodeSensorConfigMapName, Namespace: cmNamespace}, cm); err != nil {
		t.Fatal(err)
	}
	if cm.Data["FALCONCTL_OPT_TRACE"] != "debug" {
		t.Errorf("trace = %q", cm.Data["FALCONCTL_OPT_TRACE"])
	}
}
