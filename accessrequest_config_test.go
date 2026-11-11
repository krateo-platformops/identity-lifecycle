package main

import (
	"strings"
	"testing"
	"time"
)

func TestAccessRequestOptions(t *testing.T) {
	if o, err := accessRequestOptions(); o != nil || err != nil {
		t.Fatalf("off by default: got %+v %v", o, err)
	}

	t.Setenv(arEnv+"ENABLED", "true")
	if _, err := accessRequestOptions(); err == nil || !strings.Contains(err.Error(), arEnv+"KEYCLOAK_URL") {
		t.Fatalf("enabled without Keycloak settings: want an error naming them, got %v", err)
	}
	for k, v := range map[string]string{
		"KEYCLOAK_URL": "https://kc.example.com", "KEYCLOAK_REALM": "r", "KEYCLOAK_CLIENT_ID": "c",
		"KEYCLOAK_SECRET_NAMESPACE": "krateo-system", "KEYCLOAK_SECRET_NAME": "kc", "KEYCLOAK_SECRET_KEY": "secret",
	} {
		t.Setenv(arEnv+k, v)
	}
	o, err := accessRequestOptions()
	if err != nil {
		t.Fatal(err)
	}
	if o.Namespace != "krateo-access-requests" || o.Group != "tenants" || o.EmailLifespan != 72*time.Hour ||
		o.ClientConfigNamespace != "krateo-system" || o.HubSpot != nil || o.KeycloakSecret.Name != "kc" {
		t.Fatalf("defaults: %+v", o)
	}

	t.Setenv(arEnv+"HUBSPOT_ENABLED", "true")
	if _, err := accessRequestOptions(); err == nil || !strings.Contains(err.Error(), arEnv+"HUBSPOT_PORTAL_ID") {
		t.Fatalf("HubSpot enabled without settings: got %v", err)
	}
	t.Setenv(arEnv+"EMAIL_LIFESPAN", "10s")
	if _, err := accessRequestOptions(); err == nil || !strings.Contains(err.Error(), "EMAIL_LIFESPAN") {
		t.Fatalf("a 10s link: got %v", err)
	}
}
