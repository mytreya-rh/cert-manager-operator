package trustmanager

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
)

// certificateRequestPolicyGVK/trustManagerPolicyName mirror
// pkg/operator/staticresources.go's identically-named/valued constants:
// pkg/operator.StaticResourceBootstrap is the triplet's sole owner in both directions
// (create and delete), driven by this same TrustManager CR's
// spec.trustManagerConfig.approverPolicy.enabled field. This package never creates,
// updates, or deletes the triplet itself -- it only ever reads whether it currently
// exists, purely for the ApproverPolicyIntegrationStaged observability condition
// below. See approver-policy-implementation-plan.md §1.4.2 and
// approver-policy-seamless-design.md §3.3/§4.3 for why splitting "create" and
// "delete" across two independently-resyncing components would just have one
// silently undo the other on its next resync.
var certificateRequestPolicyGVK = schema.GroupVersionKind{
	Group:   "policy.cert-manager.io",
	Version: "v1alpha1",
	Kind:    "CertificateRequestPolicy",
}

// trustManagerPolicyName is the fixed name of the CertificateRequestPolicy that
// covers trust-manager's own webhook serving certificate -- see
// bindata/base/certificaterequestpolicy_trust-manager-policy.yml.
const trustManagerPolicyName = "trust-manager-policy"

// reflectApproverPolicyIntegration mirrors trustManager.Spec...ApproverPolicy.Enabled
// into trustManager.Status.ApproverPolicyWebhookPolicy (the same passthrough pattern
// already used for SecretTargetsPolicy/DefaultCAPackagePolicy/
// FilterExpiredCertificatesPolicy in updateStatusObservedState), and sets the
// ApproverPolicyIntegrationStaged condition purely by reading whether the
// CertificateRequestPolicy triplet currently exists -- deliberately not by reading
// the spec field itself, since the true source of truth is "does it actually exist
// right now," which can transiently lag a just-changed spec value by up to one
// pkg/operator.StaticResourceBootstrap resync tick. Returns whether the status
// changed, matching updateStatusObservedState's own return convention so both can
// feed the same "was anything actually different" check in the caller.
//
// This function only ever issues a Get against the triplet's CertificateRequestPolicy
// -- it must never create, update, or delete it (see the var doc comment above).
func (r *Reconciler) reflectApproverPolicyIntegration(ctx context.Context, trustManager *v1alpha1.TrustManager) bool {
	changed := false

	if policy := trustManager.Spec.TrustManagerConfig.ApproverPolicy.Enabled; trustManager.Status.ApproverPolicyWebhookPolicy != policy {
		trustManager.Status.ApproverPolicyWebhookPolicy = policy
		changed = true
	}

	staged, err := r.approverPolicyIntegrationStaged(ctx)
	if err != nil {
		r.log.Error(err, "failed to determine whether the approver-policy webhook integration triplet exists; leaving ApproverPolicyIntegrationStaged unchanged")
		return changed
	}

	status := metav1.ConditionFalse
	reason := v1alpha1.ReasonNotStaged
	if staged {
		status = metav1.ConditionTrue
		reason = v1alpha1.ReasonStaged
	}
	if trustManager.Status.SetCondition(v1alpha1.ApproverPolicyIntegrationStaged, status, reason, "") {
		changed = true
	}

	return changed
}

// approverPolicyIntegrationStaged reports whether the trust-manager-policy
// CertificateRequestPolicy currently exists. A plain unstructured Get resolved via
// the manager's REST mapper -- no generated typed client exists for this
// externally-owned CRD (see pkg/operator/staticresources.go's identical approach),
// and none is needed here since this package never writes it.
func (r *Reconciler) approverPolicyIntegrationStaged(ctx context.Context) (bool, error) {
	policy := &unstructured.Unstructured{}
	policy.SetGroupVersionKind(certificateRequestPolicyGVK)
	err := r.Get(ctx, types.NamespacedName{Name: trustManagerPolicyName}, policy)
	if err == nil {
		return true, nil
	}
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	return false, fmt.Errorf("failed to get certificaterequestpolicy %q: %w", trustManagerPolicyName, err)
}
