package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
	"github.com/cert-manager/webhook-freedns/freedns"
)

var GroupName = os.Getenv("GROUP_NAME")
var UserName = os.Getenv("FREEDNS_USERNAME")
var Password = os.Getenv("FREEDNS_PASSWORD")
var CookieSecretName = os.Getenv("FREEDNS_COOKIE_SECRET_NAME")
var Namespace = os.Getenv("POD_NAMESPACE")

var logger = logf.Log.WithName("freedns")

func main() {
	if GroupName == "" {
		panic("GROUP_NAME must be specified")
	}
	if UserName == "" {
		panic("FREEDNS_USERNAME must be specified")
	}
	if Password == "" {
		panic("FREEDNS_PASSWORD must be specified")
	}
	if CookieSecretName == "" || Namespace == "" {
		panic("FREEDNS_COOKIE_SECRET_NAME and POD_NAMESPACE must be specified")
	}

	// This will register our custom DNS provider with the webhook serving
	// library, making it available as an API under the provided GroupName.
	// You can register multiple DNS provider implementations with a single
	// webhook, where the Name() method will be used to disambiguate between
	// the different implementations.
	cmd.RunWebhookServer(GroupName,
		&customDNSProviderSolver{},
	)
}

// customDNSProviderSolver implements the provider-specific logic needed to
// 'present' an ACME challenge TXT record for your own DNS provider.
//
// It must implement the [webhook.Solver] interface:
// https://pkg.go.dev/github.com/cert-manager/cert-manager/pkg/acme/webhook#Solver
type customDNSProviderSolver struct {
	client kubernetes.Interface
	mu     sync.Mutex // Avoid simultaneous logins in this webhook instance.
}

var _ webhook.Solver = (*customDNSProviderSolver)(nil)

// customDNSProviderConfig is a structure that is used to decode into when
// solving a DNS01 challenge.
// This information is provided by cert-manager, and may be a reference to
// additional configuration that's needed to solve the challenge for this
// particular certificate or issuer.
// This typically includes references to Secret resources containing DNS
// provider credentials, in cases where a 'multi-tenant' DNS solver is being
// created.
// If you do *not* require per-issuer or per-certificate configuration to be
// provided to your webhook, you can skip decoding altogether in favour of
// using CLI flags or similar to provide configuration.
// You should not include sensitive information here. If credentials need to
// be used by your provider here, you should reference a Kubernetes Secret
// resource and fetch these credentials using a Kubernetes clientset.
type customDNSProviderConfig struct {
	// Change the two fields below according to the format of the configuration
	// to be decoded.
	// These fields will be set by users in the
	// `issuer.spec.acme.dns01.providers.webhook.config` field.

	//Email           string `json:"email"`
	SecretRef string `json:"secretName"`
	//APIKeySecretRef v1.SecretKeySelector `json:"apiKeySecretRef"`
}

// Name is used as the name for this DNS solver when referencing it on the ACME
// Issuer resource.
// This should be unique **within the group name**, i.e. you can have two
// solvers configured with the same Name() **so long as they do not co-exist
// within a single webhook deployment**.
// For example, `cloudflare` may be used as the name of a solver.
func (c *customDNSProviderSolver) Name() string {
	return "freedns-solver"
}

// Present is responsible for actually presenting the DNS record with the
// DNS provider.
// This method should tolerate being called multiple times with the same value.
// cert-manager itself will later perform a self check to ensure that the
// solver has correctly configured the DNS provider.
func (c *customDNSProviderSolver) Present(ch *v1alpha1.ChallengeRequest) error {
	domainName := freedns.GetDomainFromZone(ch.ResolvedZone)
	_zone := strings.TrimRight(ch.ResolvedFQDN, ".")
	_zone = strings.TrimSuffix(_zone, domainName)
	_zone = strings.TrimRight(_zone, ".")
	_key := "\"" + ch.Key + "\""
	return c.withSession(domainName, func(dnsObj *freedns.FreeDNS) error {
		return dnsObj.AddRecord("TXT", _zone, _key, false, "")
	})
}

// CleanUp should delete the relevant TXT record from the DNS provider console.
// If multiple TXT records exist with the same record name (e.g.
// _acme-challenge.example.com) then **only** the record with the same `key`
// value provided on the ChallengeRequest should be cleaned up.
// This is in order to facilitate multiple DNS validations for the same domain
// concurrently.
func (c *customDNSProviderSolver) CleanUp(ch *v1alpha1.ChallengeRequest) error {
	_addr := strings.TrimRight(ch.ResolvedFQDN, ".")
	_key := "\"" + ch.Key + "\""
	return c.withSession(freedns.GetDomainFromZone(ch.ResolvedZone), func(dnsObj *freedns.FreeDNS) error {
		id, err := dnsObj.FindRecord(_addr, "TXT", _key)
		if errors.Is(err, freedns.ErrRecordNotFound) {
			return nil // A repeated cleanup has nothing left to remove.
		}
		if err != nil {
			return err
		}
		logger.V(logf.InfoLevel).Info(fmt.Sprintf("(id=%s) TXT Record: %s %s", id, _addr, _key))
		if id == "" {
			return nil
		}
		return dnsObj.DeleteRecord(id)
	})
}

// withSession reads the shared cookie on each request. The required domain lookup
// also checks whether FreeDNS still accepts it, without an extra validation call.
func (c *customDNSProviderSolver) withSession(domain string, operation func(*freedns.FreeDNS) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.client == nil {
		return errors.New("Kubernetes client is not initialized")
	}
	secret, err := c.client.CoreV1().Secrets(Namespace).Get(context.Background(), CookieSecretName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read FreeDNS cookie Secret: %w", err)
	}
	dnsObj := &freedns.FreeDNS{Logger: logger}
	if value := string(secret.Data["dns_cookie"]); value != "" {
		dnsObj.AuthCookie = &http.Cookie{Name: "dns_cookie", Value: value}
	}

	if dnsObj.AuthCookie != nil {
		err = dnsObj.SelectDomain(domain)
		if err != nil && !errors.Is(err, freedns.ErrCookieExpired) {
			return err
		}
	}
	if dnsObj.AuthCookie == nil || errors.Is(err, freedns.ErrCookieExpired) {
		if err := c.loginAndSave(dnsObj); err != nil {
			return err
		}
		if err := dnsObj.SelectDomain(domain); err != nil {
			return err
		}
	}
	if err := operation(dnsObj); errors.Is(err, freedns.ErrCookieExpired) {
		// The cookie can expire between the domain lookup and the DNS operation.
		// Retry only an explicit authentication failure, at most once.
		if err := c.loginAndSave(dnsObj); err != nil {
			return err
		}
		if err := dnsObj.SelectDomain(domain); err != nil {
			return err
		}
		return operation(dnsObj)
	} else {
		return err
	}
}

func (c *customDNSProviderSolver) loginAndSave(dnsObj *freedns.FreeDNS) error {
	if err := dnsObj.Login(UserName, Password); err != nil {
		return err
	}
	return c.saveCookie(dnsObj.AuthCookie.Value)
}

func (c *customDNSProviderSolver) saveCookie(value string) error {
	// Patch only this key; the API leaves the other Secret data alone.
	patch, err := json.Marshal(map[string]any{"data": map[string][]byte{"dns_cookie": []byte(value)}})
	if err != nil {
		return err
	}
	_, err = c.client.CoreV1().Secrets(Namespace).Patch(context.Background(), CookieSecretName, types.MergePatchType, patch, metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("save FreeDNS cookie to Secret: %w", err)
	}
	return nil
}

// Initialize will be called when the webhook first starts.
// This method can be used to instantiate the webhook, i.e. initialising
// connections or warming up caches.
// Typically, the kubeClientConfig parameter is used to build a Kubernetes
// client that can be used to fetch resources from the Kubernetes API, e.g.
// Secret resources containing credentials used to authenticate with DNS
// provider accounts.
// The stopCh can be used to handle early termination of the webhook, in cases
// where a SIGTERM or similar signal is sent to the webhook process.
func (c *customDNSProviderSolver) Initialize(kubeClientConfig *rest.Config, stopCh <-chan struct{}) error {
	cl, err := kubernetes.NewForConfig(kubeClientConfig)
	if err != nil {
		return err
	}
	c.client = cl

	logger.V(logf.InfoLevel).Info("FreeDNS webhook starting", "build", freedns.Timestamp, "tag", freedns.IMAGE_TAG)

	return nil
}

// loadConfig is a small helper function that decodes JSON configuration into
// the typed config struct.
func loadConfig(cfgJSON *extapi.JSON) (customDNSProviderConfig, error) {
	cfg := customDNSProviderConfig{}
	// handle the 'base case' where no configuration has been provided
	if cfgJSON == nil {
		return cfg, nil
	}
	if err := json.Unmarshal(cfgJSON.Raw, &cfg); err != nil {
		return cfg, fmt.Errorf("error decoding solver config: %v", err)
	}

	return cfg, nil
}
