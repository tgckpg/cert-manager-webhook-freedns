package main

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestSaveCookiePreservesCredentials(t *testing.T) {
	oldNamespace, oldSecretName := Namespace, CookieSecretName
	Namespace, CookieSecretName = "test", "freedns-auth"
	defer func() { Namespace, CookieSecretName = oldNamespace, oldSecretName }()

	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: CookieSecretName, Namespace: Namespace},
		Data: map[string][]byte{
			"FREEDNS_USERNAME": []byte("user"),
			"FREEDNS_PASSWORD": []byte("password"),
		},
	})
	solver := &customDNSProviderSolver{client: client}
	if err := solver.saveCookie("new-cookie"); err != nil {
		t.Fatal(err)
	}
	secret, err := client.CoreV1().Secrets(Namespace).Get(context.Background(), CookieSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"FREEDNS_USERNAME": "user",
		"FREEDNS_PASSWORD": "password",
		"dns_cookie":       "new-cookie",
	} {
		if got := string(secret.Data[key]); got != want {
			t.Errorf("%s: got %q, want %q", key, got, want)
		}
	}
}
