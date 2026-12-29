package falcon

import (
	"context"
	stderrors "errors"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These specs hold a FalconDeployment that still sets credential fields the API now rejects, as one stored by an
// earlier release does. The API server cannot create one, so crdtest.Seed does.
var _ = Describe("FalconDeployment with fields that are no longer supported", func() {
	const (
		name         = "fd-deprecated-fields"
		clientSecret = "fd-inline-client-secret"
		token        = "0123abcd"
	)
	ctx := context.Background()
	key := client.ObjectKey{Name: name}

	var (
		reconciler *FalconDeploymentReconciler
		recorder   *events.FakeRecorder
	)

	// newFalconDeployment returns a FalconDeployment that deploys nothing, so a reconcile that gets past the check has
	// no workload to create.
	newFalconDeployment := func() *falconv1alpha1.FalconDeployment {
		registry := falconv1alpha1.RegistrySpec{Type: falconv1alpha1.RegistryTypeCrowdStrike}
		return &falconv1alpha1.FalconDeployment{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: falconv1alpha1.FalconDeploymentSpec{
				Registry:                  registry,
				DeployAdmissionController: ptr.To(false),
				DeployNodeSensor:          ptr.To(false),
				DeployImageAnalyzer:       ptr.To(false),
				DeployContainerSensor:     ptr.To(false),
				DeployClusterGuard:        ptr.To(false),
				FalconAdmission:           falconv1alpha1.FalconAdmissionSpec{Registry: registry},
				FalconImageAnalyzer:       falconv1alpha1.FalconImageAnalyzerSpec{Registry: registry},
				FalconContainerSensor:     falconv1alpha1.FalconContainerSpec{Registry: registry},
			},
		}
	}

	failedCondition := func() *metav1.Condition {
		stored := &falconv1alpha1.FalconDeployment{}
		ExpectWithOffset(1, k8sClient.Get(ctx, key, stored)).To(Succeed())
		return meta.FindStatusCondition(stored.Status.Conditions, falconv1alpha1.ConditionFailed)
	}

	BeforeEach(func() {
		recorder = events.NewFakeRecorder(10)
		reconciler = &FalconDeploymentReconciler{Client: k8sClient, Reader: k8sClient, Scheme: k8sClient.Scheme(), Recorder: recorder}
		for _, obj := range []client.Object{
			&falconv1alpha1.FalconAdmission{}, &falconv1alpha1.FalconNodeSensor{},
			&falconv1alpha1.FalconImageAnalyzer{}, &falconv1alpha1.FalconContainer{},
		} {
			Expect(k8sClient.DeleteAllOf(ctx, obj)).To(Succeed())
		}
	})

	AfterEach(func() {
		Expect(k8sClient.DeleteAllOf(ctx, &falconv1alpha1.FalconDeployment{})).To(Succeed())
	})

	It("names the credentials of the FalconDeployment and of every child spec, stops with a terminal error, and creates nothing", func() {
		const want = "spec.falcon_api.client_id, spec.falcon_api.client_secret, spec.falconNodeSensor.falcon.provisioning_token, " +
			"spec.falconContainerSensor.injector.aitap.aidrCollectorApiToken are no longer supported; " +
			"use falconSecret and aitap.useExistingSecret with aitap.aidrSecretName instead. Remove the fields to resume reconciliation."
		fd := newFalconDeployment()
		fd.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientId: "id", ClientSecret: clientSecret}
		fd.Spec.FalconNodeSensor.Falcon.PToken = token
		fd.Spec.FalconContainerSensor.Injector.AITap.AidrCollectorApiToken = "aidr-token-value"
		fd.Spec.DeployNodeSensor = ptr.To(true)
		Expect(crdtest.Seed(ctx, k8sClient, fd)).To(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		Expect(err).To(HaveOccurred())
		Expect(stderrors.Is(err, reconcile.TerminalError(nil))).To(BeTrue(), "the error must be terminal so it is not retried with backoff: %v", err)
		Expect(err.Error()).To(ContainSubstring(want))
		for _, value := range []string{clientSecret, token, "aidr-token-value"} {
			Expect(err.Error()).NotTo(ContainSubstring(value))
		}

		cond := failedCondition()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonDeprecatedField))
		Expect(cond.Message).To(Equal(want))

		Expect(recorder.Events).To(HaveLen(1))
		Expect(<-recorder.Events).To(Equal("Warning DeprecatedFieldSet " + want))

		By("Creating none of the resources it deploys")
		nodeSensors := &falconv1alpha1.FalconNodeSensorList{}
		Expect(k8sClient.List(ctx, nodeSensors)).To(Succeed())
		Expect(nodeSensors.Items).To(BeEmpty())
	})

	It("keeps returning the error, but emits the event once per generation", func() {
		fd := newFalconDeployment()
		fd.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientSecret: clientSecret}
		Expect(crdtest.Seed(ctx, k8sClient, fd)).To(Succeed())

		for range 3 {
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(stderrors.Is(err, reconcile.TerminalError(nil))).To(BeTrue())
		}

		Expect(recorder.Events).To(HaveLen(1))
	})

	It("reconciles normally once the fields are removed, and clears the condition", func() {
		fd := newFalconDeployment()
		// A set region needs no API call to resolve it.
		fd.Spec.FalconAPI = &falconv1alpha1.FalconAPI{CloudRegion: "us-1", ClientSecret: clientSecret}
		Expect(crdtest.Seed(ctx, k8sClient, fd)).To(Succeed())
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).To(HaveOccurred())
		Expect(failedCondition()).NotTo(BeNil())

		By("Removing the field")
		cr := &falconv1alpha1.FalconDeployment{}
		Expect(k8sClient.Get(ctx, key, cr)).To(Succeed())
		cr.Spec.FalconAPI.ClientSecret = ""
		Expect(k8sClient.Update(ctx, cr)).To(Succeed())

		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		Expect(err).NotTo(HaveOccurred())
		Expect(failedCondition()).To(BeNil(), "the deprecation condition must not outlive the field")
		stored := &falconv1alpha1.FalconDeployment{}
		Expect(k8sClient.Get(ctx, key, stored)).To(Succeed())
		Expect(meta.IsStatusConditionTrue(stored.Status.Conditions, falconv1alpha1.ConditionSuccess)).To(BeTrue(), "the reconcile must have gone on to completion")
	})

	It("does not report a FalconDeployment that only uses falconSecret", func() {
		fd := newFalconDeployment()
		fd.Spec.FalconAPI = &falconv1alpha1.FalconAPI{CloudRegion: "us-1"}
		fd.Spec.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, Namespace: "falcon-secrets", SecretName: "falcon-secret"}
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "falcon-secrets"}}))).To(Succeed())
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "falcon-secret", Namespace: "falcon-secrets"},
			StringData: map[string]string{"falcon-client-id": "secret-client-id", "falcon-client-secret": "secret-client-secret"},
		}
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, secret))).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, secret))).To(Succeed()) })
		Expect(k8sClient.Create(ctx, fd)).To(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		Expect(err).NotTo(HaveOccurred())
		Expect(recorder.Events).To(BeEmpty())
		Expect(failedCondition()).To(BeNil())
	})

	It("lets a FalconDeployment that is being deleted go away", func() {
		fd := newFalconDeployment()
		fd.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientSecret: clientSecret}
		fd.Finalizers = []string{"test.crowdstrike.com/hold"}
		Expect(crdtest.Seed(ctx, k8sClient, fd)).To(Succeed())
		Expect(k8sClient.Delete(ctx, fd)).To(Succeed())

		stored := &falconv1alpha1.FalconDeployment{}
		Expect(k8sClient.Get(ctx, key, stored)).To(Succeed())
		Expect(stored.DeletionTimestamp).NotTo(BeNil())
		stored.Finalizers = nil
		Expect(k8sClient.Update(ctx, stored)).To(Succeed(), "deleting must not be blocked by the stored value")

		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &falconv1alpha1.FalconDeployment{}))).To(BeTrue())
	})
})
