package falcon

import (
	"context"
	"errors"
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
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These specs hold a FalconNodeSensor that still sets credential fields the API now rejects, as one stored by an
// earlier release does. The API server cannot create one, so crdtest.Seed does.
var _ = Describe("FalconNodeSensor with fields that are no longer supported", Ordered, func() {
	const (
		name             = "deprecated-fields-sensor"
		clientSecret     = "inline-client-secret-value"
		provisioningTkn  = "0123abcd"
		replacementError = "spec.falcon_api.client_id, spec.falcon_api.client_secret, spec.falcon.provisioning_token are no longer supported; use falconSecret instead. Remove the fields to resume reconciliation."
	)

	var (
		ctx        = context.Background()
		cid        = "1234567890ABCDEF1234567890ABCDEF-12"
		installNS  string
		key        = types.NamespacedName{Name: name}
		reconciler *FalconNodeSensorReconciler
		recorder   *events.FakeRecorder
		stopTrack  func()
		counter    int
	)

	newSensor := func() *falconv1alpha1.FalconNodeSensor {
		return &falconv1alpha1.FalconNodeSensor{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: falconv1alpha1.FalconNodeSensorSpec{
				Falcon:           falconv1alpha1.FalconUnified{FalconSensor: falconv1alpha1.FalconSensor{CID: &cid}},
				Node:             falconv1alpha1.FalconNodeSensorConfig{Image: "example.com/image:test"},
				InstallNamespace: installNS,
			},
		}
	}

	withInlineValues := func(s *falconv1alpha1.FalconNodeSensor) *falconv1alpha1.FalconNodeSensor {
		s.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientId: "inline-client-id", ClientSecret: clientSecret}
		s.Spec.Falcon.PToken = provisioningTkn
		return s
	}

	reconcileOnce := func() error {
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		return err
	}

	drainEvents := func() []string {
		var got []string
		for {
			select {
			case e := <-recorder.Events:
				got = append(got, e)
			default:
				return got
			}
		}
	}

	failedCondition := func() *metav1.Condition {
		stored := &falconv1alpha1.FalconNodeSensor{}
		ExpectWithOffset(1, k8sReader.Get(ctx, key, stored)).To(Succeed())
		return meta.FindStatusCondition(stored.Status.Conditions, falconv1alpha1.ConditionFailed)
	}

	BeforeEach(func() {
		counter++
		installNS = fmt.Sprintf("deprecated-fields-%d", counter)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: installNS}})).To(Succeed())

		tracker, cancel := sensorversion.NewTestTracker()
		stopTrack = cancel
		recorder = events.NewFakeRecorder(20)
		reconciler = &FalconNodeSensorReconciler{
			Client:   k8sClient,
			Reader:   k8sReader,
			Scheme:   k8sClient.Scheme(),
			Recorder: recorder,
			tracker:  tracker,
		}
	})

	AfterEach(func() {
		stopTrack()

		cr := &falconv1alpha1.FalconNodeSensor{}
		if err := k8sClient.Get(ctx, key, cr); err == nil {
			cr.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, cr)).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, cr))).To(Succeed())
		}
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sReader.Get(ctx, key, &falconv1alpha1.FalconNodeSensor{}))
		}, 10*time.Second, 200*time.Millisecond).Should(BeTrue())

		_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: installNS}})
		_ = k8sClient.Delete(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: common.NodeClusterRoleBindingName}})
	})

	It("stops with a terminal error, a Failed condition and a Warning event, and creates no workload", func() {
		Expect(crdtest.Seed(ctx, k8sClient, withInlineValues(newSensor()))).To(Succeed())

		err := reconcileOnce()

		Expect(err).To(HaveOccurred())
		Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeTrue(), "the error must be terminal so it is not retried with backoff: %v", err)
		Expect(err.Error()).To(ContainSubstring(replacementError))
		Expect(err.Error()).NotTo(ContainSubstring(clientSecret))
		Expect(err.Error()).NotTo(ContainSubstring(provisioningTkn))

		By("Recording the cause on the resource")
		cond := failedCondition()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonDeprecatedField))
		Expect(cond.Message).To(Equal(replacementError))

		By("Emitting one Warning event without the values")
		got := drainEvents()
		Expect(got).To(HaveLen(1))
		Expect(got[0]).To(Equal("Warning DeprecatedFieldSet " + replacementError))

		By("Leaving the cluster untouched")
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: name, Namespace: installNS}, &appsv1.DaemonSet{}))).To(BeTrue(), "no DaemonSet")
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: name + "-config", Namespace: installNS}, &corev1.ConfigMap{}))).To(BeTrue(), "no ConfigMap")
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: name + "-config-secret", Namespace: installNS}, &corev1.Secret{}))).To(BeTrue(), "no Secret")
		stored := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		Expect(stored.Finalizers).To(BeEmpty())
	})

	It("keeps returning the error, but emits the event once per generation", func() {
		Expect(crdtest.Seed(ctx, k8sClient, withInlineValues(newSensor()))).To(Succeed())

		for range 3 {
			Expect(errors.Is(reconcileOnce(), reconcile.TerminalError(nil))).To(BeTrue())
		}

		Expect(drainEvents()).To(HaveLen(1))
	})

	It("reconciles normally once the fields are removed, and clears the condition", func() {
		Expect(crdtest.Seed(ctx, k8sClient, withInlineValues(newSensor()))).To(Succeed())
		Expect(reconcileOnce()).To(HaveOccurred())
		Expect(failedCondition()).NotTo(BeNil())

		By("Replacing the inline values with falconSecret, as the error asks")
		const secretName = "falcon-credentials"
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: installNS},
			StringData: map[string]string{
				"falcon-client-id":          "secret-client-id",
				"falcon-client-secret":      "secret-client-secret",
				"falcon-cid":                cid,
				"falcon-provisioning-token": provisioningTkn,
			},
		})).To(Succeed())
		cr := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sClient.Get(ctx, key, cr)).To(Succeed())
		cr.Spec.FalconAPI = nil
		cr.Spec.Falcon.PToken = ""
		cr.Spec.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, Namespace: installNS, SecretName: secretName}
		Expect(k8sClient.Update(ctx, cr)).To(Succeed())

		for range 5 {
			Expect(reconcileOnce()).To(Succeed())
		}

		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: name, Namespace: installNS}, &appsv1.DaemonSet{})).To(Succeed())
		Expect(failedCondition()).To(BeNil(), "the deprecation condition must not outlive the fields")
		stored := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		Expect(meta.IsStatusConditionTrue(stored.Status.Conditions, falconv1alpha1.ConditionSuccess)).To(BeTrue())
		Expect(drainEvents()).To(HaveLen(1), "only the event from before the fix")
	})

	It("lets a resource that is being deleted finalize and go away", func() {
		cr := withInlineValues(newSensor())
		cr.Finalizers = []string{common.FalconFinalizer}
		cr.Spec.Node.NodeCleanup = ptr.To(true) // skip the cleanup DaemonSet, which needs nodes
		Expect(crdtest.Seed(ctx, k8sClient, cr)).To(Succeed())
		Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		stored := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		Expect(stored.DeletionTimestamp).NotTo(BeNil())
		Expect(stored.Spec.Falcon.PToken).To(Equal(provisioningTkn), "the resource still holds the value")

		// The deletion branch comes after the passes that create the namespace objects, which requeue.
		for range 6 {
			Expect(reconcileOnce()).To(Succeed(), "a resource being deleted must not get the deprecation error")
		}

		err := k8sReader.Get(ctx, key, &falconv1alpha1.FalconNodeSensor{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the finalizer must be removed so the resource is gone: %v", err)
		Expect(drainEvents()).To(BeEmpty())
	})

	It("does not report a resource owned by a FalconDeployment", func() {
		cr := withInlineValues(newSensor())
		cr.OwnerReferences = []metav1.OwnerReference{{
			APIVersion:         falconv1alpha1.GroupVersion.String(),
			Kind:               "FalconDeployment",
			Name:               "deployment",
			UID:                "5b0b6b43-0b0f-4f4e-9d2c-2f3d4b6f6a11",
			Controller:         ptr.To(true),
			BlockOwnerDeletion: ptr.To(true),
		}}
		Expect(crdtest.Seed(ctx, k8sClient, cr)).To(Succeed())

		for range 5 {
			Expect(reconcileOnce()).To(Succeed())
		}

		Expect(drainEvents()).To(BeEmpty())
		Expect(failedCondition()).To(BeNil())
	})
})
