package falcon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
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

const (
	iarClientID     = "iar-client-id-value"
	iarClientSecret = "iar-client-secret-value"
)

var _ = Describe("FalconImageAnalyzer with a self-managed falconSecret", func() {
	const crName = "iar-self-managed"
	const secretName = "falcon-creds"

	var (
		ctx        = context.Background()
		cid        = "1234567890ABCDEF1234567890ABCDEF-12"
		ns         string
		counter    int
		key        types.NamespacedName
		reconciler *FalconImageAnalyzerReconciler
		recorder   *events.FakeRecorder
	)

	newCR := func(fs falconv1alpha1.FalconSecret) *falconv1alpha1.FalconImageAnalyzer {
		return &falconv1alpha1.FalconImageAnalyzer{
			ObjectMeta: metav1.ObjectMeta{Name: crName + fmt.Sprint(counter), Namespace: ns},
			Spec: falconv1alpha1.FalconImageAnalyzerSpec{
				InstallNamespace: ns,
				FalconAPI:        &falconv1alpha1.FalconAPI{CID: &cid, CloudRegion: "us-1"},
				FalconSecret:     fs,
				Image:            "example.com/image:test",
				Registry:         falconv1alpha1.RegistrySpec{Type: "crowdstrike"},
			},
		}
	}
	enabled := falconv1alpha1.FalconSecret{Enabled: true, SecretName: secretName}
	createSecret := func(data map[string]string) {
		ExpectWithOffset(1, k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: ns}, StringData: data})).To(Succeed())
	}
	full := func() map[string]string {
		return map[string]string{"falcon-client-id": iarClientID, "falcon-client-secret": iarClientSecret}
	}
	reconcileN := func(n int) {
		for range n {
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
		}
	}
	getDep := func() *appsv1.Deployment {
		d := &appsv1.Deployment{}
		ExpectWithOffset(1, k8sReader.Get(ctx, types.NamespacedName{Name: key.Name, Namespace: ns}, d)).To(Succeed())
		return d
	}
	failed := func() *metav1.Condition {
		cr := &falconv1alpha1.FalconImageAnalyzer{}
		ExpectWithOffset(1, k8sReader.Get(ctx, key, cr)).To(Succeed())
		return meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
	}
	env := func(c corev1.Container, name string) *corev1.EnvVar {
		for _, e := range c.Env {
			if e.Name == name {
				return &e
			}
		}
		return nil
	}

	BeforeEach(func() {
		counter++
		ns = fmt.Sprintf("iar-self-managed-%d", counter)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		recorder = events.NewFakeRecorder(20)
		reconciler = &FalconImageAnalyzerReconciler{Client: k8sClient, Reader: k8sReader, Scheme: k8sClient.Scheme(), Recorder: recorder}
		key = types.NamespacedName{Name: crName + fmt.Sprint(counter), Namespace: ns}
	})

	AfterEach(func() {
		cr := &falconv1alpha1.FalconImageAnalyzer{}
		if err := k8sClient.Get(ctx, key, cr); err == nil {
			_ = k8sClient.Delete(ctx, cr)
		}
		_ = k8sClient.Delete(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: imageClusterRoleBindingName}})
		_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	})

	It("passes the API client to the pod from the Secret and keeps it out of the ConfigMap", func() {
		// Catches: AGENT_CLIENT_ID/SECRET staying in the ConfigMap, or being optional.
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(3)

		c := getDep().Spec.Template.Spec.Containers[0]
		for env_, k := range map[string]string{"AGENT_CLIENT_ID": "falcon-client-id", "AGENT_CLIENT_SECRET": "falcon-client-secret"} {
			e := env(c, env_)
			Expect(e).NotTo(BeNil(), env_)
			Expect(e.Value).To(BeEmpty())
			Expect(e.ValueFrom.SecretKeyRef.Name).To(Equal(secretName))
			Expect(e.ValueFrom.SecretKeyRef.Key).To(Equal(k))
			Expect(*e.ValueFrom.SecretKeyRef.Optional).To(BeFalse())
		}
		Expect(env(c, "FALCONCTL_OPT_PROVISIONING_TOKEN")).To(BeNil(), "the Image Analyzer does not use the provisioning token")

		cm := &corev1.ConfigMap{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, cm)).To(Succeed())
		Expect(cm.Data).NotTo(HaveKey("AGENT_CLIENT_ID"))
		Expect(cm.Data).NotTo(HaveKey("AGENT_CLIENT_SECRET"))
		for _, v := range cm.Data {
			Expect(v).NotTo(Or(Equal(iarClientID), Equal(iarClientSecret)))
		}
		Expect(cm.Data["AGENT_CID"]).To(Equal(cid))
	})

	It("rolls the Deployment when the Secret changes, and leaves it alone otherwise", func() {
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(3)
		before := getDep().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(before).NotTo(BeEmpty())
		gen := getDep().Generation
		reconcileN(2)
		Expect(getDep().Generation).To(Equal(gen))

		stored := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: secretName, Namespace: ns}, stored)).To(Succeed())
		stored.Data["falcon-client-secret"] = []byte("rotated-value")
		Expect(k8sClient.Update(ctx, stored)).To(Succeed())
		reconcileN(2)
		after := getDep().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(after).To(Equal(stored.ResourceVersion))
		Expect(after).NotTo(Equal(before))
	})

	It("updates a Deployment that an older operator created, in place", func() {
		// Catches: the update path never comparing env, leaving credentials in the ConfigMap only.
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(3)
		dep := getDep()
		c := &dep.Spec.Template.Spec.Containers[0]
		var kept []corev1.EnvVar
		for _, e := range c.Env {
			if e.Name != "AGENT_CLIENT_ID" && e.Name != "AGENT_CLIENT_SECRET" {
				kept = append(kept, e)
			}
		}
		c.Env = kept
		delete(dep.Spec.Template.Annotations, common.FalconSecretVersionAnnotation)
		Expect(k8sClient.Update(ctx, dep)).To(Succeed())
		cm := &corev1.ConfigMap{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, cm)).To(Succeed())
		cm.Data["AGENT_CLIENT_ID"] = iarClientID
		cm.Data["AGENT_CLIENT_SECRET"] = iarClientSecret
		Expect(k8sClient.Update(ctx, cm)).To(Succeed())

		reconcileN(3)

		got := getDep().Spec.Template.Spec.Containers[0]
		Expect(env(got, "AGENT_CLIENT_ID")).NotTo(BeNil())
		Expect(env(got, "AGENT_CLIENT_SECRET")).NotTo(BeNil())
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, cm)).To(Succeed())
		Expect(cm.Data).NotTo(HaveKey("AGENT_CLIENT_ID"))
		Expect(cm.Data).NotTo(HaveKey("AGENT_CLIENT_SECRET"))
	})

	It("waits, without creating the Deployment, when the Secret or a required key is missing", func() {
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(2)
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name, Namespace: ns}, &appsv1.Deployment{}))).To(BeTrue())
		Expect(failed().Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNotFound))

		createSecret(map[string]string{"falcon-client-id": iarClientID})
		reconcileN(2)
		cond := failed()
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretInvalid))
		Expect(cond.Message).To(ContainSubstring("falcon-client-secret"))
		Expect(cond.Message).NotTo(ContainSubstring(iarClientID))
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name, Namespace: ns}, &appsv1.Deployment{}))).To(BeTrue())
	})

	It("reports a falconSecret.namespace other than installNamespace", func() {
		fs := enabled
		fs.Namespace = "elsewhere"
		Expect(crdtest.Seed(ctx, k8sClient, newCR(fs))).To(Succeed())
		reconcileN(1)
		cond := failed()
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNamespace))
		Expect(cond.Message).To(And(ContainSubstring("elsewhere"), ContainSubstring(ns)))
	})

	It("never stores a credential on the FalconImageAnalyzer", func() {
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(4)
		stored := &falconv1alpha1.FalconImageAnalyzer{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		raw, err := json.Marshal(stored)
		Expect(err).NotTo(HaveOccurred())
		for _, v := range []string{iarClientID, iarClientSecret} {
			Expect(string(raw)).NotTo(ContainSubstring(v))
		}
	})

	Context("when the resource still sets credential fields", func() {
		withInline := func() *falconv1alpha1.FalconImageAnalyzer {
			cr := newCR(falconv1alpha1.FalconSecret{})
			cr.Spec.FalconAPI.ClientId = "inline-id-value"
			cr.Spec.FalconAPI.ClientSecret = "inline-secret-value"
			return cr
		}

		It("stops with a terminal error, a condition and one event, and creates nothing", func() {
			Expect(crdtest.Seed(ctx, k8sClient, withInline())).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeTrue())
			Expect(err.Error()).NotTo(ContainSubstring("inline-secret-value"))
			Expect(failed().Reason).To(Equal(falconv1alpha1.ReasonUnsupportedField))
			Expect(recorder.Events).To(HaveLen(1))
			Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name, Namespace: ns}, &appsv1.Deployment{}))).To(BeTrue())
			Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, &corev1.ConfigMap{}))).To(BeTrue())
		})

		It("resumes, and clears the condition, once the fields are removed", func() {
			Expect(crdtest.Seed(ctx, k8sClient, withInline())).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).To(HaveOccurred())
			createSecret(full())
			cr := &falconv1alpha1.FalconImageAnalyzer{}
			Expect(k8sClient.Get(ctx, key, cr)).To(Succeed())
			cr.Spec.FalconAPI.ClientId = ""
			cr.Spec.FalconAPI.ClientSecret = ""
			cr.Spec.FalconSecret = enabled
			Expect(k8sClient.Update(ctx, cr)).To(Succeed())
			reconcileN(3)
			Expect(failed()).To(BeNil())
			Expect(getDep()).NotTo(BeNil())
		})

		It("is not reported when a FalconDeployment owns it", func() {
			cr := withInline()
			yes := true
			cr.OwnerReferences = []metav1.OwnerReference{{APIVersion: falconv1alpha1.GroupVersion.String(), Kind: "FalconDeployment",
				Name: "fd", UID: "11111111-1111-1111-1111-111111111111", Controller: &yes}}
			Expect(crdtest.Seed(ctx, k8sClient, cr)).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeFalse())
			Expect(recorder.Events).To(BeEmpty())
		})
	})
})

var _ = time.Second
