package operator

import (
	"context"
	"fmt"
	"reflect"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"

	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/resource/resourceapply"
	"github.com/openshift/library-go/pkg/operator/resource/resourceread"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
	certmanoperatorclient "github.com/openshift/cert-manager-operator/pkg/operator/clientset/versioned"
	"github.com/openshift/cert-manager-operator/pkg/operator/assets"
	"github.com/openshift/cert-manager-operator/pkg/operator/operatorclient"
)

// RBAC for the static-resource bootstrap itself.
//
// The "use" rule with an explicit resourceName is required, not just
// convenient: Kubernetes' RBAC escalation check refuses to let this
// ServiceAccount create/update a ClusterRole that grants a permission this
// ServiceAccount does not itself already hold (see
// k8s.io/kubernetes/plugin/pkg/admission/rbac/rbacregistry -- "attempting to
// grant RBAC permissions not currently held"). Discovered live: without this
// rule, applyTriplet's own ClusterRole apply is rejected outright and the
// operator's whole startup sequence fails (staticresources.Run returns an
// error from RunOperator, since the initial Sync is synchronous by design).
//
// +kubebuilder:rbac:groups=policy.cert-manager.io,resources=certificaterequestpolicies,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=policy.cert-manager.io,resources=certificaterequestpolicies,verbs=use,resourceNames=trust-manager-policy

// Asset names for the bindata/base/ directory: resources applied unconditionally
// by the operator itself, independent of any CR's existence. See
// approver-policy-seamless-design.md §3.3 / approver-policy-implementation-plan.md §1.4.0b.
const (
	certificateRequestPolicyAssetName = "base/certificaterequestpolicy_trust-manager-policy.yml"
	staticClusterRoleAssetName        = "base/clusterrole_trust-manager-policy.yml"
	staticClusterRoleBindingAssetName = "base/clusterrolebinding_trust-manager-policy.yml"

	// trustManagerObjectName is the singleton name enforced by the TrustManager CRD.
	trustManagerObjectName = "cluster"

	// staticResourceFieldOwner identifies this bootstrap step's writes for events/audit purposes.
	staticResourceFieldOwner = "cert-manager-operator-static-resources"
)

// certificateRequestPolicyGVR identifies the upstream approver-policy
// CertificateRequestPolicy resource. There is no generated typed client for
// this externally-owned CRD, so it is manipulated via the dynamic client with
// plain get-then-create-or-update semantics (nothing else ever writes this
// object, so no SSA conflict handling is needed).
var certificateRequestPolicyGVR = schema.GroupVersionResource{
	Group:    "policy.cert-manager.io",
	Version:  "v1alpha1",
	Resource: "certificaterequestpolicies",
}

// StaticResourceBootstrap is the sole owner -- in both directions -- of the
// CertificateRequestPolicy + ClusterRole + ClusterRoleBinding triplet that lets
// trust-manager's own webhook serving certificate be approved by approver-policy
// once approver-policy becomes active on the cluster.
//
// It runs unconditionally, before and independent of any per-CR controller,
// any feature gate, and any decision about whether trust-manager or
// approver-policy are actually deployed: by default it ensures the triplet is
// present. Only an explicit
// TrustManager/cluster spec.trustManagerConfig.approverPolicy.enabled=="Disabled"
// makes it ensure the triplet is absent instead. Because this is the only
// component that ever creates *or* deletes the triplet, there is no other
// actor left to fight it back into existence (or delete it out from under a
// desired state) on the next resync.
type StaticResourceBootstrap struct {
	kubeClient                kubernetes.Interface
	dynamicClient              dynamic.Interface
	certManagerOperatorClient certmanoperatorclient.Interface
	recorder                  events.Recorder
}

// NewStaticResourceBootstrap constructs a StaticResourceBootstrap.
func NewStaticResourceBootstrap(
	kubeClient kubernetes.Interface,
	dynamicClient dynamic.Interface,
	certManagerOperatorClient certmanoperatorclient.Interface,
	recorder events.Recorder,
) *StaticResourceBootstrap {
	return &StaticResourceBootstrap{
		kubeClient:                kubeClient,
		dynamicClient:              dynamicClient,
		certManagerOperatorClient: certManagerOperatorClient,
		recorder:                  recorder,
	}
}

// desiredEnabled reads TrustManager/cluster (read-only) to determine whether
// the triplet should be present. Absence of the CR, or an unset/"Enabled"
// value, both mean "present" -- the triplet's existence is deliberately
// independent of whether TrustManager itself exists yet (design doc §3.3).
func (b *StaticResourceBootstrap) desiredEnabled(ctx context.Context) (bool, error) {
	tm, err := b.certManagerOperatorClient.OperatorV1alpha1().TrustManagers().Get(ctx, trustManagerObjectName, v1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to get trustmanagers.operator.openshift.io/%s: %w", trustManagerObjectName, err)
	}
	if tm.Spec.TrustManagerConfig.ApproverPolicy.Enabled == v1alpha1.ApproverPolicyWebhookDisabled {
		return false, nil
	}
	return true, nil
}

// Sync runs one full reconcile of the triplet's desired presence/absence.
// Idempotent: safe to call on every resync tick and on every TrustManager
// informer event.
func (b *StaticResourceBootstrap) Sync(ctx context.Context) error {
	enabled, err := b.desiredEnabled(ctx)
	if err != nil {
		return fmt.Errorf("failed to determine desired approver-policy webhook integration state: %w", err)
	}
	if enabled {
		return b.applyTriplet(ctx)
	}
	return b.removeTriplet(ctx)
}

func (b *StaticResourceBootstrap) applyTriplet(ctx context.Context) error {
	clusterRole := resourceread.ReadClusterRoleV1OrDie(assets.MustAsset(staticClusterRoleAssetName))
	if _, _, err := resourceapply.ApplyClusterRole(ctx, b.kubeClient.RbacV1(), b.recorder, clusterRole); err != nil {
		return fmt.Errorf("failed to apply clusterrole %q: %w", clusterRole.Name, err)
	}

	clusterRoleBinding := resourceread.ReadClusterRoleBindingV1OrDie(assets.MustAsset(staticClusterRoleBindingAssetName))
	if _, _, err := resourceapply.ApplyClusterRoleBinding(ctx, b.kubeClient.RbacV1(), b.recorder, clusterRoleBinding); err != nil {
		return fmt.Errorf("failed to apply clusterrolebinding %q: %w", clusterRoleBinding.Name, err)
	}

	policy := resourceread.ReadUnstructuredOrDie(assets.MustAsset(certificateRequestPolicyAssetName))
	if err := unstructured.SetNestedStringSlice(policy.Object, []string{operatorclient.TargetNamespace}, "spec", "selector", "namespace", "matchNames"); err != nil {
		return fmt.Errorf("failed to set namespace selector on certificaterequestpolicy %q: %w", policy.GetName(), err)
	}
	return b.applyCertificateRequestPolicy(ctx, policy)
}

// applyCertificateRequestPolicy implements plain get-then-create-or-update
// semantics against the dynamic client (no generated typed client exists for
// this externally-owned CRD, and no SSA is needed since this is the only writer).
func (b *StaticResourceBootstrap) applyCertificateRequestPolicy(ctx context.Context, desired *unstructured.Unstructured) error {
	client := b.dynamicClient.Resource(certificateRequestPolicyGVR)

	existing, err := client.Get(ctx, desired.GetName(), v1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := client.Create(ctx, desired, v1.CreateOptions{FieldManager: staticResourceFieldOwner}); err != nil {
			return fmt.Errorf("failed to create certificaterequestpolicy %q: %w", desired.GetName(), err)
		}
		b.recorder.Eventf("CertificateRequestPolicyCreated", "certificaterequestpolicy %q created", desired.GetName())
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to get certificaterequestpolicy %q: %w", desired.GetName(), err)
	}

	if reflect.DeepEqual(existing.Object["spec"], desired.Object["spec"]) &&
		reflect.DeepEqual(existing.GetLabels(), desired.GetLabels()) {
		return nil
	}

	updated := existing.DeepCopy()
	updated.Object["spec"] = desired.Object["spec"]
	updated.SetLabels(desired.GetLabels())
	if _, err := client.Update(ctx, updated, v1.UpdateOptions{FieldManager: staticResourceFieldOwner}); err != nil {
		return fmt.Errorf("failed to update certificaterequestpolicy %q: %w", desired.GetName(), err)
	}
	b.recorder.Eventf("CertificateRequestPolicyUpdated", "certificaterequestpolicy %q updated", desired.GetName())
	return nil
}

func (b *StaticResourceBootstrap) removeTriplet(ctx context.Context) error {
	// Delete the CertificateRequestPolicy first: this immediately revokes the
	// approval surface, then RBAC cleanup follows. Order doesn't affect
	// correctness (both together define the surface) but this ordering fails
	// safely first.
	policy := resourceread.ReadUnstructuredOrDie(assets.MustAsset(certificateRequestPolicyAssetName))
	if err := b.dynamicClient.Resource(certificateRequestPolicyGVR).Delete(ctx, policy.GetName(), v1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to delete certificaterequestpolicy %q: %w", policy.GetName(), err)
	}

	clusterRoleBinding := resourceread.ReadClusterRoleBindingV1OrDie(assets.MustAsset(staticClusterRoleBindingAssetName))
	if _, _, err := resourceapply.DeleteClusterRoleBinding(ctx, b.kubeClient.RbacV1(), b.recorder, clusterRoleBinding); err != nil {
		return fmt.Errorf("failed to delete clusterrolebinding %q: %w", clusterRoleBinding.Name, err)
	}

	clusterRole := resourceread.ReadClusterRoleV1OrDie(assets.MustAsset(staticClusterRoleAssetName))
	if _, _, err := resourceapply.DeleteClusterRole(ctx, b.kubeClient.RbacV1(), b.recorder, clusterRole); err != nil {
		return fmt.Errorf("failed to delete clusterrole %q: %w", clusterRole.Name, err)
	}

	return nil
}

// Run performs an initial synchronous Sync (so the triplet is in its desired
// state before this function returns -- callers rely on this for §4's
// "bootstrap runs before any operand's first CertificateRequest" ordering
// guarantee), then keeps it correct via both a periodic resync (self-heals any
// out-of-band change, e.g. a manually deleted ClusterRole) and a lightweight
// event handler on the TrustManager informer (so flipping
// spec.trustManagerConfig.approverPolicy.enabled takes effect promptly rather
// than waiting up to a full resync interval).
func (b *StaticResourceBootstrap) Run(ctx context.Context, trustManagerInformer cache.SharedIndexInformer, resyncInterval time.Duration) error {
	if err := b.Sync(ctx); err != nil {
		return fmt.Errorf("initial static-resource bootstrap sync failed: %w", err)
	}

	syncOnEvent := func(interface{}) {
		if err := b.Sync(ctx); err != nil {
			klog.Errorf("static-resource bootstrap: event-triggered sync failed: %v", err)
		}
	}
	if _, err := trustManagerInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    syncOnEvent,
		UpdateFunc: func(_, _ interface{}) { syncOnEvent(nil) },
		DeleteFunc: syncOnEvent,
	}); err != nil {
		return fmt.Errorf("failed to register static-resource bootstrap event handler: %w", err)
	}

	go wait.UntilWithContext(ctx, func(ctx context.Context) {
		if err := b.Sync(ctx); err != nil {
			klog.Errorf("static-resource bootstrap: periodic sync failed: %v", err)
		}
	}, resyncInterval)

	return nil
}
