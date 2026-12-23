package configurationresolver

import (
	"context"
	"testing"
)

// The resolver's trust rules between providers (security findings L5 and L6).

// depthTwoResolver resolves template at depth 2 from providers, allowing only template's keys.
func depthTwoResolver(t *testing.T, template string, providers ...ValueProvider) *ConfigurationItemResolver {
	t.Helper()
	token := NewDefaultToken()
	reader, err := NewConfigurationItemReader(token)
	if err != nil {
		t.Fatal(err)
	}
	reader.ReadKeysString(template)
	resolver, err := NewConfigurationItemResolver(token, reader, providers...)
	if err != nil {
		t.Fatal(err)
	}
	if resolver, err = resolver.WithMaxResolutionDepth(2); err != nil {
		t.Fatal(err)
	}
	return resolver
}

const bannerTemplate = "password=${db-password};banner=${banner}"

func TestResolver_AtDepthTwo_ResolvesItemsInAnyProvidersValues(t *testing.T) {
	// The behaviour ValuesOnly is for: a lower provider's value copies a secret the template allows.
	secrets := newMapValueProvider(map[string]string{"db-password": "s3cret"})
	settings := newMapValueProvider(map[string]string{"banner": "${db-password}"})
	got := mustResolveToString(t, depthTwoResolver(t, bannerTemplate, secrets, settings), bannerTemplate)
	if want := "password=s3cret;banner=s3cret"; got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

func TestResolver_AtDepthTwo_InsertsAValuesOnlyProvidersValueAsItIs(t *testing.T) {
	secrets := newMapValueProvider(map[string]string{"db-password": "s3cret"})
	settings := newMapValueProvider(map[string]string{"banner": "${db-password}"})
	got := mustResolveToString(t, depthTwoResolver(t, bannerTemplate, secrets, ValuesOnly(settings)), bannerTemplate)
	if want := "password=s3cret;banner=${db-password}"; got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

func TestResolver_AtDepthTwo_StillResolvesATrustedProvidersItems(t *testing.T) {
	template := "url=${url};banner=${banner}"
	trusted := newMapValueProvider(map[string]string{"url": "https://${host}/", "host": "db.internal"})
	settings := newMapValueProvider(map[string]string{"banner": "${host}"})
	resolver := depthTwoResolver(t, template+"${host}", trusted, ValuesOnly(settings))
	got := mustResolveToString(t, resolver, template)
	if want := "url=https://db.internal/;banner=${host}"; got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

func TestResolver_ValuesOnly_HoldsThroughANestedComposite(t *testing.T) {
	secrets := newMapValueProvider(map[string]string{"db-password": "s3cret"})
	settings := newMapValueProvider(map[string]string{"banner": "${db-password}"})
	inner := mustComposite(t, newMapValueProvider(map[string]string{}), ValuesOnly(settings))
	got := mustResolveToString(t, depthTwoResolver(t, bannerTemplate, secrets, inner), bannerTemplate)
	if want := "password=s3cret;banner=${db-password}"; got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

func TestResolver_ValuesOnly_IsTheOnlyProvider(t *testing.T) {
	settings := newMapValueProvider(map[string]string{"banner": "${db-password}", "db-password": "s3cret"})
	got := mustResolveToString(t, depthTwoResolver(t, bannerTemplate, ValuesOnly(settings)), bannerTemplate)
	if want := "password=s3cret;banner=${db-password}"; got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

func TestBuilder_AddValuesOnlyProtectedCache_InsertsItsValuesAsTheyAre(t *testing.T) {
	token := NewDefaultToken()
	reader, err := NewConfigurationItemReader(token)
	if err != nil {
		t.Fatal(err)
	}
	reader.ReadKeysString(bannerTemplate)
	resolver, err := NewConfigurationResolverBuilder().
		WithToken(token).
		WithReader(reader).
		AddProtectedCache(newPlainSource("db-password", "s3cret")).
		AddValuesOnlyProtectedCache(newPlainSource("banner", "${db-password}")).
		AddValuesOnlyValueProvider(newMapValueProvider(map[string]string{"other": "${db-password}"})).
		WithMaxResolutionDepth(2).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := mustResolveToString(t, resolver, bannerTemplate), "password=s3cret;banner=${db-password}"; got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

func TestBuilder_AddValuesOnly_RefusesNil(t *testing.T) {
	if _, err := NewConfigurationResolverBuilder().AddValuesOnlyValueProvider(nil).Build(); err == nil {
		t.Error("AddValuesOnlyValueProvider(nil) built")
	}
	if _, err := NewConfigurationResolverBuilder().AddValuesOnlyProtectedCache(nil).Build(); err == nil {
		t.Error("AddValuesOnlyProtectedCache(nil) built")
	}
}

func TestValuesOnly_PanicsOnNil(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("ValuesOnly(nil) didn't panic")
		}
	}()
	ValuesOnly(nil)
}

func TestValuesOnly_ProvidesTheWrappedValues(t *testing.T) {
	provider := ValuesOnly(newSpyValueProvider(map[string]string{"k": "v"}))
	ctx := context.Background()
	if value, status, err := provider.TryGetValue(ctx, "k"); value != "v" || status != Found || err != nil {
		t.Errorf("TryGetValue = %q, %v, %v", value, status, err)
	}
	destination := make([]byte, 4)
	if written, status, err := provider.TryGetBytes(ctx, "k", destination); string(destination[:written]) != "v" || status != Found || err != nil {
		t.Errorf("TryGetBytes = %q, %v, %v", destination[:written], status, err)
	}
}

func TestResolver_AnEmptyValueIsMissing_AndFallsThroughToTheNextProvider(t *testing.T) {
	// Decision D2: an empty value is missing, as throughout HkdfGuard's caches, so a source can't
	// hold a key as deliberately empty to keep a lower provider's value out.
	template := "key=${k}"
	trusted, err := NewProtectedCacheValueProvider(newPlainSource("k", ""))
	if err != nil {
		t.Fatal(err)
	}
	lower := newMapValueProvider(map[string]string{"k": "lower"})
	resolver := newTemplateResolver(t, NewDefaultToken(), mustComposite(t, trusted, lower), template)
	if got, want := mustResolveToString(t, resolver, template), "key=lower"; got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}
