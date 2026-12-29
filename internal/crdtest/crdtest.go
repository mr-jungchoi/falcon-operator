// Package crdtest helps tests that need the API server to hold an object that the CRD validation rules would reject,
// such as a custom resource that was stored before a rule existed.
package crdtest

import (
	"context"
	"fmt"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
)

// Seed creates objs while the validation rules are removed from their CRDs, then puts the rules back. The objects stay
// in the API server holding values that the restored rules would reject on create, as objects stored by an earlier
// release do. Call it only from tests that run one at a time against the API server, since it changes the CRDs.
func Seed(ctx context.Context, c client.Client, objs ...client.Object) (err error) {
	crds := map[string]client.Object{} // CRD name -> an object of its kind
	for _, obj := range objs {
		gvk, gvkErr := apiutil.GVKForObject(obj, c.Scheme())
		if gvkErr != nil {
			return gvkErr
		}
		mapping, mapErr := c.RESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version)
		if mapErr != nil {
			return mapErr
		}
		crds[mapping.Resource.Resource+"."+gvk.Group] = obj
	}

	original := map[string]any{} // CRD name -> spec as installed
	defer func() {
		for name, spec := range original {
			if restoreErr := setSpec(ctx, c, name, spec); restoreErr != nil && err == nil {
				err = restoreErr
			}
		}
		if err == nil {
			err = waitForRules(ctx, c, crds, true)
		}
	}()

	for name := range crds {
		crd, getErr := getCRD(ctx, c, name)
		if getErr != nil {
			return getErr
		}
		original[name] = runtime.DeepCopyJSONValue(crd.Object["spec"])

		stripped := runtime.DeepCopyJSONValue(crd.Object["spec"])
		removeRules(stripped)
		if err := setSpec(ctx, c, name, stripped); err != nil {
			return err
		}
	}
	if err := waitForRules(ctx, c, crds, false); err != nil {
		return err
	}

	for _, obj := range objs {
		if err := c.Create(ctx, obj); err != nil {
			return fmt.Errorf("seeding %T %s: %w", obj, obj.GetName(), err)
		}
	}
	return nil
}

func getCRD(ctx context.Context, c client.Client, name string) (*unstructured.Unstructured, error) {
	crd := &unstructured.Unstructured{}
	crd.SetGroupVersionKind(schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"})
	if err := c.Get(ctx, types.NamespacedName{Name: name}, crd); err != nil {
		return nil, fmt.Errorf("getting CRD %s: %w", name, err)
	}
	return crd, nil
}

func setSpec(ctx context.Context, c client.Client, name string, spec any) error {
	crd, err := getCRD(ctx, c, name)
	if err != nil {
		return err
	}
	crd.Object["spec"] = spec
	if err := c.Update(ctx, crd); err != nil {
		return fmt.Errorf("updating CRD %s: %w", name, err)
	}
	return nil
}

// waitForRules waits until a dry run create of a copy of each object is rejected (enforced) or accepted (not enforced).
func waitForRules(ctx context.Context, c client.Client, crds map[string]client.Object, enforced bool) error {
	deadline := time.Now().Add(30 * time.Second)
	for name, obj := range crds {
		for {
			probe := obj.DeepCopyObject().(client.Object)
			probe.SetName(obj.GetName() + "-probe")
			probe.SetResourceVersion("")
			probe.SetUID("")
			probe.SetFinalizers(nil)
			err := c.Create(ctx, probe, client.DryRunAll)
			if (enforced && apierrors.IsInvalid(err)) || (!enforced && err == nil) {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for the rules of %s (enforced=%v), last dry run: %v", name, enforced, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}

// removeRules drops every validation rule from the schema.
func removeRules(node any) {
	switch n := node.(type) {
	case map[string]any:
		delete(n, "x-kubernetes-validations")
		for _, v := range n {
			removeRules(v)
		}
	case []any:
		for _, v := range n {
			removeRules(v)
		}
	}
}

// RuleText reports whether any validation rule in the CRD schema contains text, for tests that check a rule exists.
func RuleText(spec any, text string) bool {
	switch n := spec.(type) {
	case map[string]any:
		if rules, ok := n["x-kubernetes-validations"].([]any); ok {
			for _, r := range rules {
				if rule, _ := r.(map[string]any); rule != nil && strings.Contains(fmt.Sprint(rule["rule"]), text) {
					return true
				}
			}
		}
		for _, v := range n {
			if RuleText(v, text) {
				return true
			}
		}
	case []any:
		for _, v := range n {
			if RuleText(v, text) {
				return true
			}
		}
	}
	return false
}
