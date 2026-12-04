package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
)

func TestProvider(t *testing.T) {
	// Create a new provider instance
	providerFunc := New("test-version")
	if providerFunc == nil {
		t.Fatal("Expected provider function to not be nil")
	}

	// Get the provider instance
	p := providerFunc()

	// Verify it implements the provider.Provider interface
	var _ provider.Provider = p
}

func TestProviderMetadata(t *testing.T) {
	p := &CryptoProvider{version: "1.2.3"}

	// Test Metadata method
	resp := &provider.MetadataResponse{}
	p.Metadata(nil, provider.MetadataRequest{}, resp)

	if resp.TypeName != "crypto-bin-2-pem" {
		t.Errorf("Expected TypeName to be 'crypto-bin-2-pem', got '%s'", resp.TypeName)
	}

	if resp.Version != "1.2.3" {
		t.Errorf("Expected Version to be '1.2.3', got '%s'", resp.Version)
	}
}

func TestProviderSchema(t *testing.T) {
	p := &CryptoProvider{}

	// Test Schema method - should return an empty schema
	resp := &provider.SchemaResponse{}
	p.Schema(nil, provider.SchemaRequest{}, resp)

	if resp.Schema.Type() == nil {
		t.Error("Expected schema to not be nil")
	}
}

func TestProviderConfigure(t *testing.T) {
	p := &CryptoProvider{}

	// Test Configure method - should not panic
	p.Configure(nil, provider.ConfigureRequest{}, &provider.ConfigureResponse{})
}

func TestProviderResources(t *testing.T) {
	p := &CryptoProvider{}

	// Test Resources method - should return empty slice for regular resources
	resources := p.Resources(nil)

	if resources == nil {
		t.Fatal("Expected resources to not be nil")
	}

	if len(resources) != 0 {
		t.Errorf("Expected 0 resources, got %d", len(resources))
	}
}

func TestProviderDataSources(t *testing.T) {
	p := &CryptoProvider{}

	// Test DataSources method - should return empty slice
	dataSources := p.DataSources(nil)

	if dataSources == nil {
		t.Fatal("Expected dataSources to not be nil")
	}

	if len(dataSources) != 0 {
		t.Errorf("Expected 0 data sources, got %d", len(dataSources))
	}
}

func TestProviderEphemeralResources(t *testing.T) {
	p := &CryptoProvider{}

	// Test EphemeralResources method
	resp := p.EphemeralResources(nil)

	if resp == nil {
		t.Fatal("Expected ephemeral resources to not be nil")
	}

	if len(resp) != 1 {
		t.Errorf("Expected 1 ephemeral resource, got %d", len(resp))
	}

	// Verify the resource can be instantiated
	resourceFunc := resp[0]
	resource := resourceFunc()

	if resource == nil {
		t.Fatal("Expected ephemeral resource to not be nil")
	}

	// Verify it implements the ephemeral.EphemeralResource interface
	var _ ephemeral.EphemeralResource = resource
}

func TestProviderEphemeralResourceMetadata(t *testing.T) {
	r := &KeyConvertEphemeralResource{}

	// Test Metadata method
	resp := &ephemeral.MetadataResponse{}
	r.Metadata(nil, ephemeral.MetadataRequest{ProviderTypeName: "crypto-bin-2-pem"}, resp)

	if resp.TypeName != "crypto-bin-2-pem_key_convert" {
		t.Errorf("Expected TypeName to be 'crypto-bin-2-pem_key_convert', got '%s'", resp.TypeName)
	}
}
