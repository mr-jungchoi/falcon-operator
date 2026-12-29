// Package crdvalidation tests the CRD validation rules against a real API server.
package crdvalidation

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const (
	group   = "falcon.crowdstrike.com"
	version = "v1alpha1"

	finalizer = "test.crowdstrike.com/hold"

	// Fixed values: the tests only compare them, so none needs to look like a real credential.
	valueA = "0123abcd"
	valueB = "4567cdef"
)

var (
	cl  client.Client
	env *envtest.Environment
)

func TestMain(m *testing.M) {
	env = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "starting envtest:", err)
		os.Exit(1)
	}
	cl, err = client.New(cfg, client.Options{Scheme: runtime.NewScheme()})
	if err != nil {
		fmt.Fprintln(os.Stderr, "creating client:", err)
		_ = env.Stop()
		os.Exit(1)
	}

	code := m.Run()
	_ = env.Stop()
	os.Exit(code)
}

// inlineField is one credential field that a resource no longer accepts.
type inlineField struct {
	kind     string
	plural   string
	path     []string // path of the field below the root of the object
	template string   // text the rejection message must contain
}

// emptyAllowed reports whether the field accepts an empty string at all: provisioning_token has a pattern that does not.
func (f inlineField) emptyAllowed() bool {
	return f.path[len(f.path)-1] != "provisioning_token"
}

func (f inlineField) name() string {
	return f.kind + "/" + strings.Join(f.path, ".")
}

func (f inlineField) gvk() schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: group, Version: version, Kind: f.kind}
}

func (f inlineField) newObject(name string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(f.gvk())
	obj.SetName(name)
	return obj
}

func (f inlineField) withValue(obj *unstructured.Unstructured, value string) *unstructured.Unstructured {
	if err := unstructured.SetNestedField(obj.Object, value, f.path...); err != nil {
		panic(err)
	}
	return obj
}

func (f inlineField) value(obj *unstructured.Unstructured) (string, bool) {
	v, found, _ := unstructured.NestedString(obj.Object, f.path...)
	return v, found
}

func legacyFields() []inlineField {
	const (
		idMsg     = "client_id is no longer supported; use falconSecret (falcon-client-id) instead"
		secretMsg = "client_secret is no longer supported; use falconSecret (falcon-client-secret) instead"
		tokenMsg  = "provisioning_token is no longer supported; use falconSecret (falcon-provisioning-token) instead"
		aidrMsg   = "aidrCollectorApiToken is no longer supported; use useExistingSecret with aidrSecretName instead"
	)

	var fields []inlineField
	// section is the object path of a resource spec: the root for the standalone kinds, a child section in a FalconDeployment.
	add := func(kind, plural string, section []string, api, sensor, aitap bool) {
		p := func(rest ...string) []string { return append(append([]string{}, section...), rest...) }
		if api {
			fields = append(fields,
				inlineField{kind, plural, p("falcon_api", "client_id"), idMsg},
				inlineField{kind, plural, p("falcon_api", "client_secret"), secretMsg})
		}
		if sensor {
			fields = append(fields, inlineField{kind, plural, p("falcon", "provisioning_token"), tokenMsg})
		}
		if aitap {
			fields = append(fields, inlineField{kind, plural, p("injector", "aitap", "aidrCollectorApiToken"), aidrMsg})
		}
	}

	add("FalconNodeSensor", "falconnodesensors", []string{"spec"}, true, true, false)
	add("FalconAdmission", "falconadmissions", []string{"spec"}, true, true, false)
	add("FalconContainer", "falconcontainers", []string{"spec"}, true, true, true)
	add("FalconImageAnalyzer", "falconimageanalyzers", []string{"spec"}, true, false, false)

	fd := func(section ...string) []string { return append([]string{"spec"}, section...) }
	add("FalconDeployment", "falcondeployments", fd(), true, false, false)
	add("FalconDeployment", "falcondeployments", fd("falconAdmission"), true, true, false)
	add("FalconDeployment", "falcondeployments", fd("falconNodeSensor"), true, true, false)
	add("FalconDeployment", "falcondeployments", fd("falconImageAnalyzer"), true, false, false)
	add("FalconDeployment", "falcondeployments", fd("falconContainerSensor"), true, true, true)
	return fields
}

func TestInlineValueRules(t *testing.T) {
	ctx := context.Background()
	fields := legacyFields()

	nameOf := func(f inlineField, role string) string {
		return strings.ToLower(fmt.Sprintf("%s-%s-%s", f.kind[len("Falcon"):], role, strings.ReplaceAll(strings.Join(f.path[1:], "-"), "_", "-")))
	}

	// Phase 1: the rules are installed from the generated CRDs.
	t.Run("a value is rejected when the object is created", func(t *testing.T) {
		for _, f := range fields {
			err := cl.Create(ctx, f.withValue(f.newObject(nameOf(f, "create")), valueA))
			require.Error(t, err, f.name())
			assert.True(t, apierrors.IsInvalid(err), "%s: %v", f.name(), err)
			assert.Contains(t, err.Error(), f.template, f.name())
		}
	})

	t.Run("an object without the field is accepted and adding the field is rejected", func(t *testing.T) {
		for _, f := range fields {
			obj := f.newObject(nameOf(f, "add"))
			require.NoError(t, cl.Create(ctx, obj), f.name())

			f.withValue(obj, valueA)
			err := cl.Update(ctx, obj)
			require.Error(t, err, f.name())
			assert.True(t, apierrors.IsInvalid(err), "%s: %v", f.name(), err)
			assert.Contains(t, err.Error(), f.template, f.name())
		}
	})

	t.Run("an empty value is accepted when the object is created", func(t *testing.T) {
		for _, f := range fields {
			if !f.emptyAllowed() {
				continue
			}
			err := cl.Create(ctx, f.withValue(f.newObject(nameOf(f, "empty")), ""))
			assert.NoError(t, err, f.name())
		}
	})

	// Phase 2: objects that hold a value from before the rules existed.
	roles := []string{"change", "keep", "remove", "clear", "delete"}
	var seeded []client.Object
	for _, f := range fields {
		for _, role := range roles {
			obj := f.withValue(f.newObject(nameOf(f, role)), valueA)
			obj.SetFinalizers([]string{finalizer})
			seeded = append(seeded, obj)
		}
	}
	require.NoError(t, crdtest.Seed(ctx, cl, seeded...))

	get := func(f inlineField, role string) *unstructured.Unstructured {
		obj := f.newObject(nameOf(f, role))
		require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: obj.GetName()}, obj), f.name())
		return obj
	}

	// Phase 3: the rule on objects that already hold the value.
	t.Run("changing a stored value is rejected", func(t *testing.T) {
		for _, f := range fields {
			obj := get(f, "change")
			f.withValue(obj, valueB)
			err := cl.Update(ctx, obj)
			require.Error(t, err, f.name())
			assert.True(t, apierrors.IsInvalid(err), "%s: %v", f.name(), err)
			assert.Contains(t, err.Error(), f.template, f.name())
		}
	})

	t.Run("updates that leave a stored value unchanged are allowed", func(t *testing.T) {
		for _, f := range fields {
			obj := get(f, "keep")

			obj.SetLabels(map[string]string{"edited": "true"})
			require.NoError(t, cl.Update(ctx, obj), "metadata update of %s", f.name())

			obj = get(f, "keep")
			require.NoError(t, unstructured.SetNestedField(obj.Object, "v0.0.0-test", "status", "version"), f.name())
			require.NoError(t, cl.Status().Update(ctx, obj), "status update of %s", f.name())

			obj = get(f, "keep")
			stored, found := f.value(obj)
			assert.True(t, found, f.name())
			assert.Equal(t, valueA, stored, f.name())
		}
	})

	t.Run("removing a stored value is allowed", func(t *testing.T) {
		for _, f := range fields {
			obj := get(f, "remove")
			unstructured.RemoveNestedField(obj.Object, f.path...)
			require.NoError(t, cl.Update(ctx, obj), f.name())

			_, found := f.value(get(f, "remove"))
			assert.False(t, found, f.name())
		}
	})

	t.Run("setting a stored value to an empty string is allowed", func(t *testing.T) {
		for _, f := range fields {
			if !f.emptyAllowed() {
				continue
			}
			obj := get(f, "clear")
			f.withValue(obj, "")
			require.NoError(t, cl.Update(ctx, obj), f.name())

			stored, _ := f.value(get(f, "clear"))
			assert.Empty(t, stored, f.name())
		}
	})

	t.Run("an object holding a value can be deleted", func(t *testing.T) {
		for _, f := range fields {
			obj := get(f, "delete")
			require.NoError(t, cl.Delete(ctx, obj), "deleting %s", f.name())

			// The finalizer keeps the object, which still holds the value, until it is removed.
			obj = get(f, "delete")
			require.NotNil(t, obj.GetDeletionTimestamp(), f.name())
			stored, _ := f.value(obj)
			require.Equal(t, valueA, stored, f.name())

			obj.SetFinalizers(nil)
			require.NoError(t, cl.Update(ctx, obj), "removing the finalizer of %s", f.name())

			err := cl.Get(ctx, types.NamespacedName{Name: obj.GetName()}, f.newObject(""))
			assert.True(t, apierrors.IsNotFound(err), "%s still exists: %v", f.name(), err)
		}
	})

	// Leave the API server as it was installed.
	t.Cleanup(func() {
		for _, f := range fields {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(schema.GroupVersionKind{Group: group, Version: version, Kind: f.kind + "List"})
			if cl.List(ctx, list) != nil {
				continue
			}
			for i := range list.Items {
				item := &list.Items[i]
				item.SetFinalizers(nil)
				_ = cl.Update(ctx, item)
				_ = cl.Delete(ctx, item, client.PropagationPolicy(metav1.DeletePropagationBackground))
			}
		}
	})
}
