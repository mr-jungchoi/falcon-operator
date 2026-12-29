package falcon

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/controller/common/sensorversion"
	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	"github.com/crowdstrike/falcon-operator/pkg/common"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// Fixed, obviously fake values: the specs only compare them.
const (
	secretClientID     = "spec-client-id-value"
	secretClientSecret = "spec-client-secret-value"
	secretToken        = "1a2b3c4d"
)

var _ = Describe("FalconNodeSensor with a self-managed falconSecret", func() {
	const crName = "self-managed-sensor"
	const secretName = "falcon-creds"

	var (
		ctx        = context.Background()
		cid        = "1234567890ABCDEF1234567890ABCDEF-12"
		installNS  string
		key        = types.NamespacedName{Name: crName}
		reconciler *FalconNodeSensorReconciler
		recorder   *events.FakeRecorder
		stopTrack  func()
		counter    int
	)

	reconcileN := func(n int) {
		for range n {
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
		}
	}

	createSecret := func(data map[string]string) *corev1.Secret {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: installNS}, StringData: data}
		ExpectWithOffset(1, k8sClient.Create(ctx, s)).To(Succeed())
		return s
	}
	fullSecret := func() map[string]string {
		return map[string]string{"falcon-client-id": secretClientID, "falcon-client-secret": secretClientSecret,
			"falcon-provisioning-token": secretToken, "falcon-cid": cid}
	}
	newCR := func(fs falconv1alpha1.FalconSecret) *falconv1alpha1.FalconNodeSensor {
		return &falconv1alpha1.FalconNodeSensor{
			ObjectMeta: metav1.ObjectMeta{Name: crName},
			Spec: falconv1alpha1.FalconNodeSensorSpec{
				Falcon:           falconv1alpha1.FalconUnified{FalconSensor: falconv1alpha1.FalconSensor{CID: &cid}},
				Node:             falconv1alpha1.FalconNodeSensorConfig{Image: "example.com/image:test"},
				InstallNamespace: installNS,
				FalconSecret:     fs,
			},
		}
	}
	enabled := func() falconv1alpha1.FalconSecret {
		return falconv1alpha1.FalconSecret{Enabled: true, SecretName: secretName}
	}
	getDS := func() *appsv1.DaemonSet {
		ds := &appsv1.DaemonSet{}
		ExpectWithOffset(1, k8sReader.Get(ctx, types.NamespacedName{Name: crName, Namespace: installNS}, ds)).To(Succeed())
		return ds
	}
	failed := func() *metav1.Condition {
		cr := &falconv1alpha1.FalconNodeSensor{}
		ExpectWithOffset(1, k8sReader.Get(ctx, key, cr)).To(Succeed())
		return meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
	}
	tokenEnv := func(ds *appsv1.DaemonSet) *corev1.EnvVar {
		for _, e := range ds.Spec.Template.Spec.Containers[0].Env {
			if e.Name == "FALCONCTL_OPT_PROVISIONING_TOKEN" {
				return &e
			}
		}
		return nil
	}

	BeforeEach(func() {
		counter++
		installNS = fmt.Sprintf("self-managed-%d", counter)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: installNS}})).To(Succeed())
		tracker, cancel := sensorversion.NewTestTracker()
		stopTrack = cancel
		recorder = events.NewFakeRecorder(20)
		reconciler = &FalconNodeSensorReconciler{Client: k8sClient, Reader: k8sReader, Scheme: k8sClient.Scheme(), Recorder: recorder, tracker: tracker}
	})

	AfterEach(func() {
		stopTrack()
		cr := &falconv1alpha1.FalconNodeSensor{}
		if err := k8sClient.Get(ctx, key, cr); err == nil {
			cr.SetFinalizers(nil)
			_ = k8sClient.Update(ctx, cr)
			_ = k8sClient.Delete(ctx, cr)
		}
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sReader.Get(ctx, key, &falconv1alpha1.FalconNodeSensor{}))
		}, 10*time.Second, 200*time.Millisecond).Should(BeTrue())
		_ = k8sClient.Delete(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: common.NodeClusterRoleBindingName}})
		_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: installNS}})
	})

	It("reads the provisioning token from the Secret and keeps every credential out of the ConfigMap", func() {
		// Catches: the token still being copied into the ConfigMap, or the pod not referencing the user Secret.
		secret := createSecret(fullSecret())
		Expect(k8sClient.Create(ctx, newCR(enabled()))).To(Succeed())
		reconcileN(6)

		ds := getDS()
		env := tokenEnv(ds)
		Expect(env).NotTo(BeNil())
		Expect(env.Value).To(BeEmpty())
		Expect(env.ValueFrom.SecretKeyRef.Name).To(Equal(secretName))
		Expect(env.ValueFrom.SecretKeyRef.Key).To(Equal("falcon-provisioning-token"))
		Expect(*env.ValueFrom.SecretKeyRef.Optional).To(BeTrue())

		cm := &corev1.ConfigMap{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: crName + "-config", Namespace: installNS}, cm)).To(Succeed())
		for _, v := range cm.Data {
			Expect(v).NotTo(Or(Equal(secretToken), Equal(secretClientSecret), Equal(secretClientID)))
		}
		Expect(cm.Data).NotTo(HaveKey("FALCONCTL_OPT_PROVISIONING_TOKEN"))

		By("Annotating the pod template with the Secret resourceVersion")
		stored := &corev1.Secret{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: secretName, Namespace: installNS}, stored)).To(Succeed())
		Expect(ds.Spec.Template.Annotations).To(HaveKeyWithValue(common.FalconSecretVersionAnnotation, stored.ResourceVersion))
		_ = secret
	})

	It("rolls the pods when the Secret changes and not otherwise", func() {
		// Catches: no rollout on rotation, and a rollout loop when nothing changed.
		createSecret(fullSecret())
		Expect(k8sClient.Create(ctx, newCR(enabled()))).To(Succeed())
		reconcileN(6)
		before := getDS().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(before).NotTo(BeEmpty())

		reconcileN(3)
		Expect(getDS().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]).To(Equal(before), "no write to the Secret, no new version")
		gen := getDS().Generation
		reconcileN(2)
		Expect(getDS().Generation).To(Equal(gen), "an unchanged Secret must not change the DaemonSet")

		stored := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: secretName, Namespace: installNS}, stored)).To(Succeed())
		stored.Data["falcon-provisioning-token"] = []byte("ffff0000")
		Expect(k8sClient.Update(ctx, stored)).To(Succeed())
		reconcileN(2)

		after := getDS().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(after).NotTo(Equal(before))
		Expect(after).To(Equal(stored.ResourceVersion), "the annotation is the Secret's resourceVersion, never a hash of its data")
	})

	It("never writes a credential onto the FalconNodeSensor, including through the toleration merge", func() {
		// Catches: sending the whole in-memory resource with r.Update, which would store values read from the Secret.
		createSecret(fullSecret())
		Expect(k8sClient.Create(ctx, newCR(enabled()))).To(Succeed())
		reconcileN(6)

		By("Adding a toleration directly on the DaemonSet, which the controller merges back into the CR")
		ds := getDS()
		ds.Spec.Template.Spec.Tolerations = append(ds.Spec.Template.Spec.Tolerations,
			corev1.Toleration{Key: "added-by-someone-else", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule})
		Expect(k8sClient.Update(ctx, ds)).To(Succeed())
		reconcileN(4)

		stored := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		raw, err := json.Marshal(stored)
		Expect(err).NotTo(HaveOccurred())
		for _, secretValue := range []string{secretClientID, secretClientSecret, secretToken} {
			Expect(string(raw)).NotTo(ContainSubstring(secretValue))
		}
		Expect(stored.Spec.FalconAPI).To(BeNil())
		Expect(stored.Spec.Falcon.PToken).To(BeEmpty())
		tols := stored.GetTolerations()
		var merged bool
		for _, t := range *tols {
			if t.Key == "added-by-someone-else" {
				merged = true
			}
		}
		Expect(merged).To(BeTrue(), "the toleration merge itself still works")
	})

	It("updates a DaemonSet that an older operator created, in place", func() {
		// Catches: drift detection that never compares env, leaving the old ConfigMap-token workload untouched.
		createSecret(fullSecret())
		Expect(k8sClient.Create(ctx, newCR(enabled()))).To(Succeed())
		reconcileN(6)

		By("Reverting the DaemonSet to what an older operator wrote: no secretKeyRef, no annotation")
		ds := getDS()
		c := &ds.Spec.Template.Spec.Containers[0]
		var kept []corev1.EnvVar
		for _, e := range c.Env {
			if e.Name != "FALCONCTL_OPT_PROVISIONING_TOKEN" {
				kept = append(kept, e)
			}
		}
		c.Env = kept
		delete(ds.Spec.Template.Annotations, common.FalconSecretVersionAnnotation)
		Expect(k8sClient.Update(ctx, ds)).To(Succeed())
		cm := &corev1.ConfigMap{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: crName + "-config", Namespace: installNS}, cm)).To(Succeed())
		cm.Data["FALCONCTL_OPT_PROVISIONING_TOKEN"] = secretToken
		Expect(k8sClient.Update(ctx, cm)).To(Succeed())

		reconcileN(3)

		Expect(tokenEnv(getDS())).NotTo(BeNil())
		Expect(getDS().Spec.Template.Annotations).To(HaveKey(common.FalconSecretVersionAnnotation))
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: crName + "-config", Namespace: installNS}, cm)).To(Succeed())
		Expect(cm.Data).NotTo(HaveKey("FALCONCTL_OPT_PROVISIONING_TOKEN"), "the token is removed from the ConfigMap an older operator wrote")
	})

	It("waits, without creating a workload, when the Secret does not exist yet", func() {
		// Catches: creating a DaemonSet whose pods cannot start, or crash-looping the controller.
		Expect(k8sClient.Create(ctx, newCR(enabled()))).To(Succeed())
		reconcileN(3)

		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: crName, Namespace: installNS}, &appsv1.DaemonSet{}))).To(BeTrue())
		cond := failed()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNotFound))
		Expect(cond.Message).To(ContainSubstring(secretName))
		Expect(cond.Message).To(ContainSubstring(installNS))
		Expect(recorder.Events).To(HaveLen(1))

		By("Resuming once the Secret is created, and clearing the condition")
		createSecret(fullSecret())
		reconcileN(6)
		Expect(getDS()).NotTo(BeNil())
		Expect(failed()).To(BeNil())
	})

	It("reports a Secret that has no client ID when it is needed for the CID lookup", func() {
		createSecret(map[string]string{"falcon-client-secret": secretClientSecret})
		cr := newCR(enabled())
		cr.Spec.Falcon.CID = nil
		Expect(k8sClient.Create(ctx, cr)).To(Succeed())
		reconcileN(2)

		cond := failed()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretInvalid))
		Expect(cond.Message).To(ContainSubstring("falcon-client-id"))
		Expect(cond.Message).NotTo(ContainSubstring(secretClientSecret))
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: crName, Namespace: installNS}, &appsv1.DaemonSet{}))).To(BeTrue())
	})

	It("treats a falconSecret.namespace other than installNamespace as a configuration error, not a crash loop", func() {
		// Catches: reading the Secret from another namespace that the pods could not use.
		fs := enabled()
		fs.Namespace = "somewhere-else"
		createSecret(fullSecret())
		// A resource stored before the CRD rule existed: the API server would reject it now, so it is seeded.
		Expect(crdtest.Seed(ctx, k8sClient, newCR(fs))).To(Succeed())
		reconcileN(2)

		cond := failed()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNamespace))
		Expect(cond.Message).To(ContainSubstring("somewhere-else"))
		Expect(cond.Message).To(ContainSubstring(installNS))
	})

	It("does not require the Secret when falconSecret is not enabled", func() {
		Expect(k8sClient.Create(ctx, newCR(falconv1alpha1.FalconSecret{}))).To(Succeed())
		reconcileN(6)
		ds := getDS()
		Expect(tokenEnv(ds)).To(BeNil())
		Expect(ds.Spec.Template.Annotations).NotTo(HaveKey(common.FalconSecretVersionAnnotation))
	})
})
