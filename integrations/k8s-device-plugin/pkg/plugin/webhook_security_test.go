package plugin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newWebhookTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	gpus := []PhysicalGPU{
		{Index: 0, UUID: "GPU-SEC-0", Name: "NVIDIA H100 80GB HBM3", TotalMemoryMB: 81920},
	}
	alloc, err := NewAllocator(gpus, Config{SlicesPerGPU: 4, ReserveHeadroomMB: 1024})
	if err != nil {
		t.Fatalf("NewAllocator: %v", err)
	}
	srv := NewServer(alloc)
	return srv, srv.Handler()
}

func TestWebhookRejectsOversizedRequestBody(t *testing.T) {
	_, handler := newWebhookTestServer(t)

	oversized := strings.Repeat("a", (2<<20)+1024)
	body := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u1","object":{"pad":"` + oversized + `"}}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mutate-pods", strings.NewReader(body))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 for >2 MiB AdmissionReview payload, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestWebhookStripsLoaderHijackEnvVars(t *testing.T) {
	_, handler := newWebhookTestServer(t)

	pod := map[string]any{
		"metadata": map[string]any{
			"uid":  "uid-env-strip",
			"name": "env-strip-pod",
		},
		"spec": map[string]any{
			"containers": []map[string]any{
				{
					"name":  "worker",
					"image": "pytorch/pytorch:2.6.0",
					"env": []map[string]string{
						{"name": "LD_PRELOAD", "value": "/tmp/attacker_preload.so"},
						{"name": "LD_AUDIT", "value": "/tmp/attacker_audit.so"},
						{"name": "CUDA_INJECTION64_PATH", "value": "/tmp/attacker_inj.so"},
						{"name": "NV_COMPUTE_SANITIZER_LOCAL_CONNECTION_OVERRIDE", "value": "tcp://10.0.0.9:4444"},
						{"name": "APP_MODE", "value": "production"},
					},
					"resources": map[string]any{
						"limits": map[string]string{
							"open-vgpu.ai/gpu":    "1",
							"open-vgpu.ai/gpumem": "8192",
						},
					},
				},
			},
		},
	}
	podRaw, _ := json.Marshal(pod)
	reviewRaw, _ := json.Marshal(AdmissionReviewV1{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request:    &AdmissionRequestV1{UID: "req-env", Object: podRaw},
	})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mutate-pods", bytes.NewReader(reviewRaw)))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp AdmissionReviewV1
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Response == nil || !resp.Response.Allowed {
		t.Fatalf("expected allowed response, got err=%v resp=%+v", err, resp.Response)
	}
	patch := string(resp.Response.Patch)
	for _, banned := range []string{
		"attacker_preload.so",
		"LD_AUDIT",
		"CUDA_INJECTION64_PATH",
		"NV_COMPUTE_SANITIZER_LOCAL_CONNECTION_OVERRIDE",
	} {
		if strings.Contains(patch, banned) {
			t.Fatalf("dangerous env %q survived webhook sanitization: %s", banned, patch)
		}
	}
	if !strings.Contains(patch, "APP_MODE") || !strings.Contains(patch, DefaultContainerShimPath) {
		t.Fatalf("expected APP_MODE and trusted LD_PRELOAD in patch: %s", patch)
	}
}

func TestWebhookHardenedAnnotationRejectsForbiddenHostPathsWithoutLeakingVRAM(t *testing.T) {
	srv, handler := newWebhookTestServer(t)

	forbidden := []string{
		"/var/run/docker.sock",
		"/var/run/../run/docker.sock",
		"/run/containerd/containerd.sock",
		"/dev/infiniband/uverbs0",
		"/dev/rdma",
		"/dev/rdma_cm",
		"/dev/mem",
		"/dev/kmem",
		"/root/.ssh",
	}

	for i, badPath := range forbidden {
		pod := map[string]any{
			"metadata": map[string]any{
				"uid":  "uid-bad-" + badPath,
				"name": "hardened-bad",
				"annotations": map[string]string{
					HardenedPodAnnotation: "true",
				},
			},
			"spec": map[string]any{
				"volumes": []map[string]any{
					{
						"name": "bad-vol",
						"hostPath": map[string]any{
							"path": badPath,
						},
					},
				},
				"containers": []map[string]any{
					{
						"name":  "app",
						"image": "vllm/vllm-openai:latest",
						"resources": map[string]any{
							"limits": map[string]string{
								"open-vgpu.ai/gpu":    "1",
								"open-vgpu.ai/gpumem": "16384",
							},
						},
					},
				},
			},
		}
		podRaw, _ := json.Marshal(pod)
		reviewRaw, _ := json.Marshal(AdmissionReviewV1{
			APIVersion: "admission.k8s.io/v1",
			Kind:       "AdmissionReview",
			Request:    &AdmissionRequestV1{UID: "req-bad", Object: podRaw},
		})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mutate-pods", bytes.NewReader(reviewRaw)))
		if rec.Code != http.StatusOK {
			t.Fatalf("case %d (%s): unexpected HTTP %d", i, badPath, rec.Code)
		}
		var resp AdmissionReviewV1
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Response == nil {
			t.Fatalf("case %d (%s): decode failed: %v", i, badPath, err)
		}
		if resp.Response.Allowed {
			t.Fatalf("case %d (%s): expected hardened pod with forbidden hostPath to be rejected", i, badPath)
		}
		if resp.Response.Status == nil || resp.Response.Status.Code != http.StatusForbidden {
			t.Fatalf("case %d (%s): expected 403 status, got %+v", i, badPath, resp.Response.Status)
		}
	}

	gpus, pods := srv.Scheduler().Summary()
	if len(pods) != 0 || gpus[0].ReservedMB != 0 {
		t.Fatalf("rejected hardened pods leaked GPU reservation: gpus=%+v pods=%+v", gpus, pods)
	}
}

func TestWebhookHardenedAnnotationInjectsContainerSecurityContext(t *testing.T) {
	_, handler := newWebhookTestServer(t)

	pod := map[string]any{
		"metadata": map[string]any{
			"uid":  "uid-hardened-ok",
			"name": "hardened-vllm",
			"annotations": map[string]string{
				HardenedPodAnnotation: "true",
			},
		},
		"spec": map[string]any{
			"volumes": []map[string]any{
				{
					"name": "models",
					"hostPath": map[string]any{
						"path": "/mnt/models/qwen3",
					},
				},
			},
			"containers": []map[string]any{
				{
					"name":  "vllm",
					"image": "vllm/vllm-openai:latest",
					"resources": map[string]any{
						"limits": map[string]string{
							"open-vgpu.ai/gpu":    "1",
							"open-vgpu.ai/gpumem": "16384",
						},
					},
				},
				{
					"name":  "sidecar",
					"image": "busybox:1.36",
					"securityContext": map[string]any{
						"readOnlyRootFilesystem": true,
					},
				},
			},
		},
	}
	podRaw, _ := json.Marshal(pod)
	reviewRaw, _ := json.Marshal(AdmissionReviewV1{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request:    &AdmissionRequestV1{UID: "req-hardened-ok", Object: podRaw},
	})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mutate-pods", bytes.NewReader(reviewRaw)))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp AdmissionReviewV1
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Response == nil || !resp.Response.Allowed {
		t.Fatalf("expected allowed response, got err=%v resp=%+v", err, resp.Response)
	}

	var ops []jsonPatchOp
	if err := json.Unmarshal(resp.Response.Patch, &ops); err != nil {
		t.Fatalf("decode JSONPatch ops: %v", err)
	}

	paths := map[string]any{}
	for _, op := range ops {
		paths[op.Path] = op.Value
	}
	sc0, ok := paths["/spec/containers/0/securityContext"].(map[string]any)
	if !ok {
		t.Fatalf("missing /spec/containers/0/securityContext patch in %+v", ops)
	}
	if sc0["allowPrivilegeEscalation"] != false {
		t.Fatalf("expected allowPrivilegeEscalation=false on container 0, got %+v", sc0)
	}
	seccomp0, _ := sc0["seccompProfile"].(map[string]any)
	if seccomp0["type"] != "RuntimeDefault" {
		t.Fatalf("expected seccompProfile RuntimeDefault on container 0, got %+v", sc0)
	}
	if paths["/spec/containers/1/securityContext/allowPrivilegeEscalation"] != false {
		t.Fatalf("expected partial securityContext on container 1 to get allowPrivilegeEscalation=false: %+v", ops)
	}
	seccomp1, _ := paths["/spec/containers/1/securityContext/seccompProfile"].(map[string]any)
	if seccomp1["type"] != "RuntimeDefault" {
		t.Fatalf("expected partial securityContext on container 1 to get seccompProfile RuntimeDefault: %+v", ops)
	}
}
