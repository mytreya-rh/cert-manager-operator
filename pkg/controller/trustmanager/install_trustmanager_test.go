package trustmanager

import (
	"context"
	"reflect"
	"testing"

	"github.com/google/go-cmp/cmp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
	"github.com/openshift/cert-manager-operator/pkg/controller/common/fakes"
)

// notFoundGetCalls stubs mock.GetCalls so that: TrustManager Get calls return the
// given object, and the ApproverPolicyIntegrationStaged reflection's unstructured
// CertificateRequestPolicy Get call returns NotFound -- simulating "triplet not
// staged yet" as this suite's default, isolated-unit-test baseline (the live triplet
// is pkg/operator.StaticResourceBootstrap's concern, not this package's).
func notFoundGetCalls(tm *v1alpha1.TrustManager) func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
	return func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
		switch o := obj.(type) {
		case *v1alpha1.TrustManager:
			tm.DeepCopyInto(o)
		case *unstructured.Unstructured:
			return apierrors.NewNotFound(schema.GroupResource{Group: "policy.cert-manager.io", Resource: "certificaterequestpolicies"}, key.Name)
		}
		return nil
	}
}

func TestUpdateStatusObservedState(t *testing.T) {
	t.Setenv(trustManagerImageNameEnvVarName, testImage)

	// Observed status after sync from testTrustManager() defaults (empty status fields + default spec).
	wantStatusSyncedFromDefaultSpec := v1alpha1.TrustManagerStatus{
		TrustManagerImage:               testImage,
		TrustNamespace:                  defaultTrustNamespace,
		SecretTargetsPolicy:             "",
		DefaultCAPackagePolicy:          "",
		FilterExpiredCertificatesPolicy: "",
	}

	tests := []struct {
		name             string
		trustManager     func() *v1alpha1.TrustManager
		wantStatusUpdate int
		wantStatus       v1alpha1.TrustManagerStatus
	}{
		{
			name: "updates all observed fields when status is empty",
			trustManager: func() *v1alpha1.TrustManager {
				return testTrustManager().Build()
			},
			wantStatusUpdate: 1,
			wantStatus:       wantStatusSyncedFromDefaultSpec,
		},
		{
			name: "updates all observed fields for custom spec",
			trustManager: func() *v1alpha1.TrustManager {
				return testTrustManager().
					WithTrustNamespace("custom-trust-ns").
					WithSecretTargets(v1alpha1.SecretTargetsPolicyCustom, []string{"allowed-secret"}).
					WithDefaultCAPackage(v1alpha1.DefaultCAPackagePolicyEnabled).
					WithFilterExpiredCertificates(v1alpha1.FilterExpiredCertificatesPolicyEnabled).
					Build()
			},
			wantStatusUpdate: 1,
			wantStatus: v1alpha1.TrustManagerStatus{
				TrustManagerImage:               testImage,
				TrustNamespace:                  "custom-trust-ns",
				SecretTargetsPolicy:             v1alpha1.SecretTargetsPolicyCustom,
				DefaultCAPackagePolicy:          v1alpha1.DefaultCAPackagePolicyEnabled,
				FilterExpiredCertificatesPolicy: v1alpha1.FilterExpiredCertificatesPolicyEnabled,
			},
		},
		{
			name: "no-op when observed state already matches spec and env",
			trustManager: func() *v1alpha1.TrustManager {
				tm := testTrustManager().Build()
				tm.Status.TrustManagerImage = testImage
				tm.Status.TrustNamespace = defaultTrustNamespace
				tm.Status.SecretTargetsPolicy = tm.Spec.TrustManagerConfig.SecretTargets.Policy
				tm.Status.DefaultCAPackagePolicy = tm.Spec.TrustManagerConfig.DefaultCAPackage.Policy
				tm.Status.FilterExpiredCertificatesPolicy = tm.Spec.TrustManagerConfig.FilterExpiredCertificates
				return tm
			},
			wantStatusUpdate: 0,
			wantStatus:       wantStatusSyncedFromDefaultSpec,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := testReconciler(t)
			mock := &fakes.FakeCtrlClient{}
			tm := tt.trustManager()

			// Every case in this suite runs against a NotFound triplet (see
			// notFoundGetCalls's doc comment), so all cases pick up exactly one
			// extra status write the first time through: the
			// ApproverPolicyIntegrationStaged=False/NotStaged condition getting
			// added by reflectApproverPolicyIntegration. Bump the previously
			// pre-existing-status "no-op" case's expectation by the same +1 for
			// that reason -- it stops being a true no-op once this condition
			// exists to (dis)agree with.
			wantStatusUpdate := tt.wantStatusUpdate
			if wantStatusUpdate == 0 {
				wantStatusUpdate = 1
			}

			mock.GetCalls(notFoundGetCalls(tm))
			mock.StatusUpdateCalls(func(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				return nil
			})
			r.CtrlClient = mock

			if err := r.updateStatusObservedState(tm); err != nil {
				t.Fatalf("updateStatusObservedState: %v", err)
			}
			if got := mock.StatusUpdateCallCount(); got != wantStatusUpdate {
				t.Errorf("StatusUpdateCallCount() = %d, want %d", got, wantStatusUpdate)
			}

			gotCondition := tm.Status.GetCondition(v1alpha1.ApproverPolicyIntegrationStaged)
			if gotCondition == nil {
				t.Fatalf("expected ApproverPolicyIntegrationStaged condition to be set")
			}
			if gotCondition.Status != metav1.ConditionFalse || gotCondition.Reason != v1alpha1.ReasonNotStaged {
				t.Errorf("ApproverPolicyIntegrationStaged = (%s, %s), want (%s, %s)",
					gotCondition.Status, gotCondition.Reason, metav1.ConditionFalse, v1alpha1.ReasonNotStaged)
			}

			// Compare everything except Conditions (has a non-deterministic
			// LastTransitionTime) via the rest of the struct's fields.
			gotStatus := tm.Status
			gotStatus.Conditions = nil
			if !reflect.DeepEqual(gotStatus, tt.wantStatus) {
				t.Errorf("TrustManager.Status mismatch (-want +got):\n%s", cmp.Diff(tt.wantStatus, gotStatus))
			}
		})
	}
}
