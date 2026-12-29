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
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These specs hold a FalconNodeSensor that still sets credential fields the API no longer accepts, as one stored by an
// earlier release does. The API server cannot create one, so crdtest.Seed does.
var _ = Describe("FalconNodeSensor with fields that are no longer supported", func() {
	const (
		name       = "unsupported-fields-sensor"
		inlineID   = "inline-client-id-value"
		inlineSec  = "inline-client-secret-value"
		inlineTkn  = "0123abcd"
		wantErrMsg = "spec.falcon_api.client_id is no longer supported; set falcon-client-id in the falconSecret Secret instead; " +
			"spec.falcon_api.client_secret is no longer supported; set falcon-client-secret in the falconSecret Secret instead; " +
			"spec.falcon.provisioning_token is no longer supported; set falcon-provisioning-token in the falconSecret Secret instead. " +
			"Remove the field(s) and create the Secret in the installNamespace to resume reconciliation."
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

	newSensor := func(inline bool) *falconv1alpha1.FalconNodeSensor {
		s := &falconv1alpha1.FalconNodeSensor{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: falconv1alpha1.FalconNodeSensorSpec{
				Falcon:           falconv1alpha1.FalconUnified{FalconSensor: falconv1alpha1.FalconSensor{CID: &cid}},
				Node:             falconv1alpha1.FalconNodeSensorConfig{Image: "example.com/image:test"},
				InstallNamespace: installNS,
			},
		}
		if inline {
			s.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientId: inlineID, ClientSecret: inlineSec}
			s.Spec.Falcon.PToken = inlineTkn
		}
		return s
	}
	reconcileOnce := func() error {
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		return err
	}
	drain := func() []string {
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
	failed := func() *metav1.Condition {
		cr := &falconv1alpha1.FalconNodeSensor{}
		ExpectWithOffset(1, k8sReader.Get(ctx, key, cr)).To(Succeed())
		return meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
	}

	BeforeEach(func() {
		counter++
		installNS = fmt.Sprintf("unsupported-fields-%d", counter)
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

	It("stops with a terminal error, a Failed condition and one Warning event, and creates no workload", func() {
		Expect(crdtest.Seed(ctx, k8sClient, newSensor(true))).To(Succeed())

		err := reconcileOnce()

		Expect(err).To(HaveOccurred())
		Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeTrue(), "a terminal error is not retried with backoff: %v", err)
		Expect(err.Error()).To(ContainSubstring(wantErrMsg))
		for _, v := range []string{inlineID, inlineSec, inlineTkn} {
			Expect(err.Error()).NotTo(ContainSubstring(v))
		}

		cond := failed()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonUnsupportedField))
		Expect(cond.Message).To(Equal(wantErrMsg))

		got := drain()
		Expect(got).To(HaveLen(1))
		Expect(got[0]).To(Equal("Warning " + falconv1alpha1.ReasonUnsupportedField + " " + wantErrMsg))

		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: name, Namespace: installNS}, &appsv1.DaemonSet{}))).To(BeTrue(), "no DaemonSet")
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: name + "-config", Namespace: installNS}, &corev1.ConfigMap{}))).To(BeTrue(), "no ConfigMap")
		stored := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		Expect(stored.Finalizers).To(BeEmpty())
	})

	It("emits the event once per generation however often it reconciles", func() {
		// Catches: an event on every retry.
		Expect(crdtest.Seed(ctx, k8sClient, newSensor(true))).To(Succeed())
		for range 3 {
			Expect(errors.Is(reconcileOnce(), reconcile.TerminalError(nil))).To(BeTrue())
		}
		Expect(drain()).To(HaveLen(1))
	})

	It("a resource that is being deleted still finalizes, whatever it holds", func() {
		// Catches: running the field check before the deletion branch, which would make the resource undeletable.
		sensor := newSensor(true)
		sensor.Finalizers = []string{common.FalconFinalizer}
		sensor.Spec.Node.NodeCleanup = ptrBool(true)
		Expect(crdtest.Seed(ctx, k8sClient, sensor)).To(Succeed())
		Expect(k8sClient.Delete(ctx, &falconv1alpha1.FalconNodeSensor{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())

		stored := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		Expect(stored.DeletionTimestamp).NotTo(BeNil())

		Expect(reconcileOnce()).To(Succeed())

		Eventually(func() bool {
			return apierrors.IsNotFound(k8sReader.Get(ctx, key, &falconv1alpha1.FalconNodeSensor{}))
		}, 10*time.Second, 200*time.Millisecond).Should(BeTrue(), "the finalizer is removed and the object is gone")
		Expect(drain()).To(BeEmpty(), "no warning for a resource that is going away")
	})

	It("reconciles normally once the fields are removed, and clears the condition", func() {
		Expect(crdtest.Seed(ctx, k8sClient, newSensor(true))).To(Succeed())
		Expect(reconcileOnce()).To(HaveOccurred())
		Expect(failed()).NotTo(BeNil())

		By("Creating the Secret and replacing the inline values with falconSecret, as the message asks")
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "falcon-creds", Namespace: installNS},
			StringData: map[string]string{"falcon-client-id": "x", "falcon-client-secret": "y", "falcon-cid": cid},
		})).To(Succeed())
		cr := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sClient.Get(ctx, key, cr)).To(Succeed())
		cr.Spec.FalconAPI = nil
		cr.Spec.Falcon.PToken = ""
		cr.Spec.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds"}
		Expect(k8sClient.Update(ctx, cr)).To(Succeed())

		for range 6 {
			Expect(reconcileOnce()).To(Succeed())
		}

		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: name, Namespace: installNS}, &appsv1.DaemonSet{})).To(Succeed())
		Expect(failed()).To(BeNil(), "the condition must not outlive the fields")
	})

	It("a falconSecret-only resource reconciles normally", func() {
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "falcon-creds", Namespace: installNS},
			StringData: map[string]string{"falcon-client-id": "x", "falcon-client-secret": "y"},
		})).To(Succeed())
		cr := newSensor(false)
		cr.Spec.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds"}
		Expect(k8sClient.Create(ctx, cr)).To(Succeed())
		for range 6 {
			Expect(reconcileOnce()).To(Succeed())
		}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: name, Namespace: installNS}, &appsv1.DaemonSet{})).To(Succeed())
		Expect(drain()).To(BeEmpty())
	})

	It("a FalconNodeSensor owned by a FalconDeployment is not reported, since the FalconDeployment reports for it", func() {
		sensor := newSensor(true)
		yes := true
		sensor.OwnerReferences = []metav1.OwnerReference{{APIVersion: falconv1alpha1.GroupVersion.String(), Kind: "FalconDeployment",
			Name: "fd", UID: "11111111-1111-1111-1111-111111111111", Controller: &yes}}
		Expect(crdtest.Seed(ctx, k8sClient, sensor)).To(Succeed())
		err := reconcileOnce()
		Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeFalse())
		Expect(drain()).To(BeEmpty())
		Expect(failed()).To(BeNil())
	})
})

func ptrBool(b bool) *bool { return &b }
