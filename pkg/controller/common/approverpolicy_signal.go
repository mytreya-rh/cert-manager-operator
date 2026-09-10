package common

import (
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	appslisters "k8s.io/client-go/listers/apps/v1"

	certmanoperatorlisters "github.com/openshift/cert-manager-operator/pkg/operator/listers/operator/v1alpha1"
)

const (
	// ApproverPolicyObjectName is the singleton name enforced by the ApproverPolicy CRD.
	ApproverPolicyObjectName = "cluster"

	// ApproverPolicyOperandDeploymentName is the name of the approver-policy operand
	// Deployment, deployed in the cert-manager operand namespace.
	ApproverPolicyOperandDeploymentName = "cert-manager-approver-policy"
)

// ApproverPolicyActive reports whether there is reason to believe the approver-policy
// operand is, or is about to be, active: either the ApproverPolicy/cluster CR exists
// (in any state, including one marked for deletion but not yet finalized), or the
// cert-manager-approver-policy Deployment exists in the operand namespace. The
// Deployment-exists branch is what keeps this true (and therefore keeps
// cert-manager's built-in auto-approver disabled) even after the CR itself has been
// deleted -- see approver-policy-seamless-design.md §3.4's orphan case: deletion never
// tears down the operand, so silently re-enabling the built-in approver just because
// the CR is gone would be a silent security regression.
//
// Used by the certmanager package's AutoApproverDisabled OR-check
// (approver-policy-implementation-plan.md §1.4.0/§1.4.1). Kept as a small, standalone,
// pure function purely for independent unit-testability -- deliberately takes listers
// (already-cached, informer-backed reads) rather than a generic client, matching how
// every other read in the certmanager package's controllers already works (that
// package uses library-go's factory/informer stack, not the ctrl-runtime manager the
// trustmanager/istiocsr/approverpolicy packages share).
func ApproverPolicyActive(
	approverPolicyLister certmanoperatorlisters.ApproverPolicyLister,
	deploymentLister appslisters.DeploymentLister,
	operandNamespace string,
) (bool, error) {
	_, err := approverPolicyLister.Get(ApproverPolicyObjectName)
	switch {
	case err == nil:
		return true, nil
	case apierrors.IsNotFound(err):
		// Fall through to the Deployment-exists branch below.
	default:
		return false, fmt.Errorf("failed to get approverpolicies.operator.openshift.io/%s: %w", ApproverPolicyObjectName, err)
	}

	_, err = deploymentLister.Deployments(operandNamespace).Get(ApproverPolicyOperandDeploymentName)
	switch {
	case err == nil:
		return true, nil
	case apierrors.IsNotFound(err):
		return false, nil
	default:
		return false, fmt.Errorf("failed to get deployment %s/%s: %w", operandNamespace, ApproverPolicyOperandDeploymentName, err)
	}
}
