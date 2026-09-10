package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func init() {
	SchemeBuilder.Register(&ApproverPolicy{}, &ApproverPolicyList{})
}

// ApproverPolicyList contains a list of ApproverPolicy resources.
//
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
type ApproverPolicyList struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is the standard list's metadata.
	// More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata
	metav1.ListMeta `json:"metadata"`
	Items           []ApproverPolicy `json:"items"`
}

// ApproverPolicy describes the configuration and information about the managed
// cert-manager-approver-policy deployment (vendored from upstream
// cert-manager/approver-policy). The name must be `cluster` to make ApproverPolicy
// a singleton, allowing only one instance per cluster. When an ApproverPolicy CR is
// created, this operator waits for CertManager to report that it is safe to do so
// (CertManager.status.conditions[AutoApproverDisabled]==True — see
// approver-policy-seamless-design.md §3/§3.1) before deploying the approver-policy
// operand: cert-manager's own built-in auto-approver must be verifiably disabled
// first, so a CertificateRequest is never left with zero possible approvers.
//
// Deleting this CR never tears down the operand Deployment/RBAC it created (see
// approver-policy-seamless-design.md §7) -- the same permanent, deliberate behavior
// this operator already has for TrustManager and IstioCSR. To fully remove the
// approver-policy operand, delete its Deployment/RBAC directly after deleting this CR.
//
// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=approverpolicies,scope=Cluster,categories={cert-manager-operator},shortName=approverpolicy;ap
// +kubebuilder:printcolumn:name="Phase",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="Message",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].message"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:metadata:labels={"app.kubernetes.io/name=approverpolicy", "app.kubernetes.io/part-of=cert-manager-operator"}
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'cluster'",message="ApproverPolicy is a singleton, .metadata.name must be 'cluster'"
// +operator-sdk:csv:customresourcedefinitions:displayName="ApproverPolicy"
type ApproverPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is the standard object's metadata.
	// More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata
	// +required
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// spec is the specification of the desired behavior of the ApproverPolicy.
	// +kubebuilder:validation:Required
	// +required
	Spec ApproverPolicySpec `json:"spec"`

	// status is the most recently observed status of the ApproverPolicy.
	// +kubebuilder:validation:Optional
	// +optional
	Status ApproverPolicyStatus `json:"status,omitempty"`
}

// ApproverPolicySpec defines the desired state of ApproverPolicy.
// Note: the approver-policy operand is always deployed in the cert-manager namespace.
type ApproverPolicySpec struct {
	// approverPolicyConfig configures the approver-policy operand's behavior.
	// +kubebuilder:validation:Optional
	// +optional
	ApproverPolicyConfig ApproverPolicyConfig `json:"approverPolicyConfig,omitempty"`

	// controllerConfig configures the operator's behavior for resource creation.
	// +kubebuilder:validation:Optional
	// +optional
	ControllerConfig ApproverPolicyControllerConfig `json:"controllerConfig,omitempty"`
}

// ApproverPolicyConfig configures the approver-policy operand's behavior.
type ApproverPolicyConfig struct {
	// approveSignerNames restricts which cert-manager signer names the approver-policy
	// operand's ClusterRole grants it "approve"/"deny" permission on. If empty, defaults
	// to the same broad set cert-manager's own built-in approver used
	// ("issuers.cert-manager.io/*", "clusterissuers.cert-manager.io/*"), matching the
	// coverage being replaced.
	//
	// Regardless of this field's value, this operator always additionally ensures
	// trust-manager's own webhook-certificate signer name is covered -- see
	// approver-policy-seamless-design.md §5.3 -- so a restrictive list here can never
	// strand trust-manager's webhook certificate in Pending; the resulting ClusterRole
	// always includes at least trust-manager's signer plus whatever is listed here.
	// +listType=set
	// +kubebuilder:validation:MinItems:=0
	// +kubebuilder:validation:items:MinLength:=1
	// +kubebuilder:validation:Optional
	// +optional
	ApproveSignerNames []string `json:"approveSignerNames,omitempty"`

	// logLevel configures the verbosity of approver-policy logging.
	// +kubebuilder:default:=1
	// +kubebuilder:validation:Minimum:=1
	// +kubebuilder:validation:Maximum:=5
	// +kubebuilder:validation:Optional
	// +optional
	LogLevel int32 `json:"logLevel,omitempty"`
}

// ApproverPolicyControllerConfig configures the operator's behavior for creating
// approver-policy resources.
type ApproverPolicyControllerConfig struct {
	// labels to apply to all resources created for the approver-policy deployment.
	// +mapType=granular
	// +kubebuilder:validation:MinProperties:=0
	// +kubebuilder:validation:MaxProperties:=25
	// +kubebuilder:validation:Optional
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// annotations to apply to all resources created for the approver-policy deployment.
	// +mapType=granular
	// +kubebuilder:validation:MinProperties:=0
	// +kubebuilder:validation:MaxProperties:=25
	// +kubebuilder:validation:Optional
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ApproverPolicyPhase represents the coarse-grained lifecycle phase of the
// ApproverPolicy CR's own controller. All the fine-grained internal sequencing this
// activation actually requires (waiting for cert-manager's own Deployment rollout,
// removing the cert-manager-controller-approve ClusterRole/CRB) happens inside
// CertManager's own controller (see approver-policy-implementation-plan.md §1.4.1) and
// is reported there, not here -- this phase list only needs a single dependency-wait
// phase because CertManager reports one boolean outcome
// (status.conditions[AutoApproverDisabled]), not a multi-step handshake. There is no
// "Uninstalling" phase: deleting this CR never triggers any teardown to wait on
// (approver-policy-seamless-design.md §7), matching TrustManager/IstioCSR today.
type ApproverPolicyPhase string

const (
	// ApproverPolicyPhasePending is the initial phase before the first reconcile has
	// evaluated CertManager's readiness.
	ApproverPolicyPhasePending ApproverPolicyPhase = "Pending"

	// ApproverPolicyPhaseWaitingForDependencies means CertManager has not yet reported
	// status.conditions[AutoApproverDisabled]==True. The operand is not touched while
	// in this phase -- see approver-policy-seamless-design.md §3.2.
	ApproverPolicyPhaseWaitingForDependencies ApproverPolicyPhase = "WaitingForDependencies"

	// ApproverPolicyPhaseDeploying means CertManager's readiness gate has been met and
	// the operand resources are being applied.
	ApproverPolicyPhaseDeploying ApproverPolicyPhase = "Deploying"

	// ApproverPolicyPhaseWaitingForOperandReady means the operand resources have been
	// applied and this controller is waiting for the Deployment to report
	// Available=True with all replicas ready.
	ApproverPolicyPhaseWaitingForOperandReady ApproverPolicyPhase = "WaitingForOperandReady"

	// ApproverPolicyPhaseReady means the operand Deployment is available and ready.
	ApproverPolicyPhaseReady ApproverPolicyPhase = "Ready"

	// ApproverPolicyPhaseDegraded means reconciliation encountered an error applying
	// or observing the operand (not CertManager's readiness gate, which is
	// WaitingForDependencies instead, since that is an expected wait, not an error).
	ApproverPolicyPhaseDegraded ApproverPolicyPhase = "Degraded"
)

// ApproverPolicyStatus defines the observed state of ApproverPolicy.
type ApproverPolicyStatus struct {
	// conditions holds information about the current state of the approver-policy deployment.
	ConditionalStatus `json:",inline,omitempty"`

	// approverPolicyImage is the container image (name:tag) used for approver-policy.
	ApproverPolicyImage string `json:"approverPolicyImage,omitempty"`

	// phase is the coarse-grained lifecycle phase of this CR's own controller.
	// +kubebuilder:validation:Enum:=Pending;WaitingForDependencies;Deploying;WaitingForOperandReady;Ready;Degraded
	// +optional
	Phase ApproverPolicyPhase `json:"phase,omitempty"`
}
