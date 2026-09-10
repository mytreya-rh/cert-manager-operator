package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// Degraded is the condition type used to inform state of the operator when
	// it has failed with irrecoverable error like permission issues.
	// DebugEnabled has the following options:
	//   Status:
	//   - True
	//   - False
	//   Reason:
	//   - Failed
	Degraded string = "Degraded"

	// Ready is the condition type used to inform state of readiness of the
	// operator to process istio-csr enabling requests.
	//   Status:
	//   - True
	//   - False
	//   Reason:
	//   - Progressing
	//   - Failed
	//   - Ready: operand successfully deployed and ready
	Ready string = "Ready"

	// ApproverPolicyIntegrationStaged is the condition type used on TrustManager
	// to report, purely for observability, whether the CertificateRequestPolicy
	// (+ its RBAC) that lets trust-manager's own webhook certificate get approved
	// under approver-policy currently exists on the cluster. Nothing reads this
	// condition to gate any decision: the resources it describes are created and
	// deleted unconditionally by the operator's static-resource bootstrap step,
	// independent of TrustManager's existence or any other CR (see
	// approver-policy-seamless-design.md §3.3/§4.3).
	//   Status:
	//   - True: the CertificateRequestPolicy exists
	//   - False: the CertificateRequestPolicy does not currently exist
	//   Reason:
	//   - Staged
	//   - NotStaged
	ApproverPolicyIntegrationStaged string = "ApproverPolicyIntegrationStaged"

	// OrphanedApproverPolicyOperand is the condition type used on CertManager to
	// flag, purely for observability, the anomalous "limbo" state where the
	// cert-manager-approver-policy Deployment is running but no ApproverPolicy CR
	// exists to account for it (e.g. the CR was deleted after activation, since
	// deletion never tears down the operand — see approver-policy-seamless-design.md
	// §7). This condition never influences AutoApproverDisabled: fail-safe behavior
	// (auto-approval kept disabled) is maintained regardless of its value.
	//   Status:
	//   - True: Deployment exists but ApproverPolicy CR does not
	//   - False: no such orphan detected
	//   Reason:
	//   - Orphaned
	//   - NotOrphaned
	OrphanedApproverPolicyOperand string = "OrphanedApproverPolicyOperand"

	// AutoApproverDisabled is the condition type used on CertManager to report
	// whether cert-manager's own built-in CertificateRequest auto-approver has been
	// disabled -- the signal ApproverPolicy's own controller waits on before ever
	// deploying the approver-policy operand (see
	// approver-policy-seamless-design.md §3/§3.1/§4.2). True via an OR of three
	// independent branches (spec.disableAutoApproval=="true", an ApproverPolicy/cluster
	// CR existing, or the cert-manager-approver-policy Deployment already existing) --
	// see the Reason values below for which branch is currently active. This is an
	// OpenShift-style operator condition on CertManager.status.conditions
	// ([]operatorv1.OperatorCondition), not a ConditionalStatus/[]metav1.Condition like
	// the two above: CertManager is built on library-go's OperatorStatus, not this
	// package's own ConditionalStatus type.
	//   Status:
	//   - True: auto-approval is disabled (by at least one of the three branches)
	//   - False: none of the three branches apply; built-in approver is active
	//   Reason:
	//   - DisabledBySpec
	//   - ApproverPolicyRequested
	//   - ApproverPolicyDeploymentActive
	//   - AutoApprovalEnabled
	AutoApproverDisabled string = "AutoApproverDisabled"
)

const (
	ReasonFailed string = "Failed"

	ReasonReady string = "Ready"

	ReasonInProgress string = "Progressing"

	// ReasonStaged is used with ApproverPolicyIntegrationStaged when the
	// CertificateRequestPolicy currently exists.
	ReasonStaged string = "Staged"

	// ReasonNotStaged is used with ApproverPolicyIntegrationStaged when the
	// CertificateRequestPolicy does not currently exist.
	ReasonNotStaged string = "NotStaged"

	// ReasonOrphaned is used with OrphanedApproverPolicyOperand when the
	// cert-manager-approver-policy Deployment exists without a corresponding
	// ApproverPolicy CR.
	ReasonOrphaned string = "Orphaned"

	// ReasonNotOrphaned is used with OrphanedApproverPolicyOperand when no such
	// orphan is detected.
	ReasonNotOrphaned string = "NotOrphaned"

	// ReasonDisabledBySpec is used with AutoApproverDisabled when
	// spec.disableAutoApproval == "true" on the CertManager CR.
	ReasonDisabledBySpec string = "DisabledBySpec"

	// ReasonApproverPolicyRequested is used with AutoApproverDisabled when the
	// ApproverPolicy CR exists but its operand Deployment is not yet active.
	ReasonApproverPolicyRequested string = "ApproverPolicyRequested"

	// ReasonApproverPolicyDeploymentActive is used with AutoApproverDisabled when
	// the cert-manager-approver-policy Deployment is active (regardless of
	// whether the ApproverPolicy CR currently exists — see
	// OrphanedApproverPolicyOperand for that distinction).
	ReasonApproverPolicyDeploymentActive string = "ApproverPolicyDeploymentActive"

	// ReasonAutoApprovalEnabled is used with AutoApproverDisabled (status False)
	// when none of the above conditions apply and cert-manager's built-in
	// auto-approver is active.
	ReasonAutoApprovalEnabled string = "AutoApprovalEnabled"
)

func (c *ConditionalStatus) GetCondition(t string) *metav1.Condition {
	for i, cond := range c.Conditions {
		if cond.Type == t {
			return &c.Conditions[i]
		}
	}
	return nil
}

func (c *ConditionalStatus) SetCondition(t string, cs metav1.ConditionStatus, reason, msg string) bool {
	condition := c.GetCondition(t)
	if condition == nil {
		c.Conditions = append(c.Conditions, metav1.Condition{
			Type:               t,
			Status:             cs,
			LastTransitionTime: metav1.Now(),
			Reason:             reason,
			Message:            msg,
		})
		return true
	}
	if condition.Status != cs || condition.Reason != reason {
		condition.Status = cs
		condition.LastTransitionTime = metav1.Now()
		condition.Reason = reason
		condition.Message = msg
		return true
	}
	return false
}
