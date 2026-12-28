package storage

import (
	"net/url"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

func SiteFromConfig(site config.SiteConfig) Site {
	upstreams := make([]string, 0, len(site.Upstreams))
	for _, upstream := range site.Upstreams {
		upstreams = append(upstreams, upstream.Address)
	}
	originScheme := site.OriginScheme
	if originScheme == "" {
		originScheme = OriginSchemeFromUpstreams(upstreams)
	}
	passHost := true
	if site.PassHost != nil {
		passHost = *site.PassHost
	}
	return Site{
		ID:            site.ID,
		Name:          site.Name,
		Domains:       site.Domains,
		Upstreams:     upstreams,
		ListenPort:    site.ListenPort,
		LoadBalance:   site.LoadBalance,
		EnableSSL:     site.EnableSSL,
		CertFile:      site.CertFile,
		KeyFile:       site.KeyFile,
		WAFEnabled:    site.WAF.Enabled,
		WAFMode:       site.WAF.Mode,
		ParanoiaLevel: site.WAF.ParanoiaLevel,
		Enabled:       site.Enabled,
		Advanced: SiteAdvanced{
			SchemaVersion:    siteAdvancedSchemaVersion,
			WebSocketEnabled: site.WAF.WebSocketEnabled,
			GRPCEnabled:      site.WAF.GRPCEnabled,
			Certificate: CertificateConfig{
				Mode:          site.Certificate.Mode,
				CertPEM:       site.Certificate.CertPEM,
				KeyPEM:        site.Certificate.KeyPEM,
				AutoRenew:     site.Certificate.AutoRenew,
				ForceHTTPS:    site.Certificate.ForceHTTPS,
				HSTS:          site.Certificate.HSTS,
				MinTLSVersion: site.Certificate.MinTLSVersion,
				ACME: SiteACMEConfig{
					ProviderID:    site.Certificate.ACME.ProviderID,
					DNSAPI:        site.Certificate.ACME.DNSAPI,
					AccountEmail:  site.Certificate.ACME.AccountEmail,
					Server:        site.Certificate.ACME.Server,
					KeyType:       site.Certificate.ACME.KeyType,
					ACMESHPath:    site.Certificate.ACME.ACMESHPath,
					Home:          site.Certificate.ACME.Home,
					CertDir:       site.Certificate.ACME.CertDir,
					ReloadCommand: site.Certificate.ACME.ReloadCommand,
					Domains:       cloneStrings(site.Certificate.ACME.Domains),
					Env:           cloneStringMap(site.Certificate.ACME.Env),
					Notify:        site.Certificate.ACME.Notify,
				},
			},
			Origin: OriginConfig{
				ProxyTimeout:      site.WAF.Performance.ProxyTimeout.String(),
				MaxBodyBytes:      site.WAF.Performance.MaxBodyBytes,
				MaxHeaderSize:     site.WAF.Performance.MaxHeaderBytes,
				MaxOriginInflight: site.WAF.Performance.MaxOriginInflight,
				Scheme:            originScheme,
				PassHost:          passHost,
				HostHeader:        site.HostHeader,
			},
			Protection: SiteProtectionConfig{
				AttackGuard:      site.WAF.AttackGuard,
				Bot:              cloneBoolPtr(site.WAF.BotEnabled),
				RateLimit:        cloneBoolPtr(site.WAF.RateLimitEnabled),
				ACL:              cloneBoolPtr(site.WAF.ACLEnabled),
				APISecurity:      cloneBoolPtr(site.WAF.APISecurityEnabled),
				SemanticSQL:      site.WAF.SemanticEngines.SQL,
				SemanticXSS:      site.WAF.SemanticEngines.XSS,
				SemanticRCE:      site.WAF.SemanticEngines.RCE,
				SemanticLFI:      site.WAF.SemanticEngines.LFI,
				SemanticXXE:      site.WAF.SemanticEngines.XXE,
				SemanticSSRF:     site.WAF.SemanticEngines.SSRF,
				SemanticNoSQL:    site.WAF.SemanticEngines.NoSQL,
				SemanticSSTI:     site.WAF.SemanticEngines.SSTI,
				SemanticWebshell: site.WAF.SemanticEngines.Webshell,
			},
			SemanticPolicy: SiteSemanticPolicy{
				DetectionBudget:       site.WAF.SemanticPolicy.DetectionBudget.String(),
				BudgetExhaustedPolicy: site.WAF.SemanticPolicy.BudgetExhaustedPolicy,
				DecodeDepth:           site.WAF.SemanticPolicy.DecodeDepth,
				PathAllowlist:         cloneStrings(site.WAF.SemanticPolicy.PathAllowlist),
				ParamAllowlist:        cloneStrings(site.WAF.SemanticPolicy.ParamAllowlist),
				PromoteSeconds:        site.WAF.SemanticPolicy.PromoteSeconds,
				AutoAgree:             site.WAF.SemanticPolicy.AutoAgree,
				FingerprintDeny:       cloneStrings(site.WAF.SemanticPolicy.FingerprintDeny),
				ActionThresholds:      siteSemanticActionThresholdsFromConfig(site.WAF.SemanticPolicy.ActionThresholds),
				RouteOverrides:        siteSemanticRouteOverridesFromConfig(site.WAF.SemanticPolicy.RouteOverrides),
			},
			Policy: SiteProtectionPolicy{
				WebAttack:   site.WAF.ProtectionPolicy.WebAttack,
				APISecurity: site.WAF.ProtectionPolicy.APISecurity,
				BotCC:       site.WAF.ProtectionPolicy.BotCC,
				ThreatIntel: site.WAF.ProtectionPolicy.ThreatIntel,
			},
			Rewrite: siteRewriteFromConfig(site.WAF.Rewrite),
			Response: SiteResponseConfig{
				Enabled:           site.WAF.Response.Enabled,
				MaxBodyBytes:      site.WAF.Response.MaxBodyBytes,
				SensitivePatterns: cloneStrings(site.WAF.Response.SensitivePatterns),
				Inspection:        SiteResponseInspectionPolicy{FailMode: site.WAF.Response.Inspection.FailMode},
				TamperKey:         site.WAF.Response.TamperKey,
				TamperSnapshots:   siteTamperSnapshotsFromConfig(site.WAF.Response.TamperSnapshots),
			},
			HealthCheck: SiteHealthCheckConfig{
				Enabled:            site.WAF.HealthCheck.Enabled,
				Path:               site.WAF.HealthCheck.Path,
				Interval:           site.WAF.HealthCheck.Interval.String(),
				Timeout:            site.WAF.HealthCheck.Timeout.String(),
				HealthyThreshold:   site.WAF.HealthCheck.HealthyThreshold,
				UnhealthyThreshold: site.WAF.HealthCheck.UnhealthyThreshold,
			},
			PHP2Shell: SitePHP2ShellConfig{
				Enabled:               cloneBoolPtr(site.WAF.PHP2Shell.Enabled),
				BlockUploadProgress:   site.WAF.PHP2Shell.BlockUploadProgress,
				BlockAllMultipart:     site.WAF.PHP2Shell.BlockAllMultipart,
				MaxParts:              site.WAF.PHP2Shell.MaxParts,
				MaxArrayDepth:         site.WAF.PHP2Shell.MaxArrayDepth,
				MaxEmptyFilenameParts: site.WAF.PHP2Shell.MaxEmptyFilenameParts,
				AllowPaths:            cloneStrings(site.WAF.PHP2Shell.AllowPaths),
			},
			AccessControl: SiteAccessControl{
				AuthEnabled:           site.WAF.AccessControl.AuthEnabled,
				WaitingRoom:           site.WAF.AccessControl.WaitingRoom,
				DynamicGuard:          site.WAF.AccessControl.DynamicGuard,
				TrustedCIDRs:          cloneStrings(site.WAF.AccessControl.TrustedCIDRs),
				TrustedProxyProviders: cloneStringSlicesMap(site.WAF.AccessControl.TrustedProxyProviders),
			},
			AccessLogEnabled: cloneBoolPtr(site.WAF.AccessLogEnabled),
			CustomRules:      siteCustomRulesFromConfig(site.WAF.CustomRules),
		},
	}
}

// OriginSchemeFromUpstreams infers a shared transport only when upstreams agree.
// Mixed transports keep an empty override so each URL retains its own scheme.
func OriginSchemeFromUpstreams(upstreams []string) string {
	var inferred string
	for _, address := range upstreams {
		address = strings.TrimSpace(address)
		scheme := "http"
		if strings.Contains(address, "://") {
			parsed, err := url.Parse(address)
			if err != nil {
				continue
			}
			switch strings.ToLower(parsed.Scheme) {
			case "https", "wss":
				scheme = "https"
			case "http", "ws":
			default:
				continue
			}
		}
		if inferred != "" && inferred != scheme {
			return ""
		}
		inferred = scheme
	}
	if inferred != "" {
		return inferred
	}
	return "http"
}

func SiteToConfig(site Site) config.SiteConfig {
	upstreams := make([]config.UpstreamConfig, 0, len(site.Upstreams))
	for _, upstream := range site.Upstreams {
		upstreams = append(upstreams, config.UpstreamConfig{Address: upstream, Weight: 1})
	}
	mode := site.WAFMode
	if mode == "" {
		mode = "block"
	}
	originScheme := site.Advanced.Origin.Scheme
	if originScheme == "" {
		originScheme = OriginSchemeFromUpstreams(site.Upstreams)
	}
	timeout := parseDuration(site.Advanced.Origin.ProxyTimeout, 30*time.Second)
	return config.SiteConfig{
		ID:           site.ID,
		Name:         site.Name,
		Domains:      site.Domains,
		Upstreams:    upstreams,
		ListenPort:   site.ListenPort,
		LoadBalance:  site.LoadBalance,
		Enabled:      site.Enabled,
		EnableSSL:    site.EnableSSL,
		CertFile:     site.CertFile,
		KeyFile:      site.KeyFile,
		OriginScheme: originScheme,
		PassHost:     cloneBoolPtr(&site.Advanced.Origin.PassHost),
		HostHeader:   site.Advanced.Origin.HostHeader,
		Certificate: config.SiteCertificateConfig{
			Mode:          site.Advanced.Certificate.Mode,
			CertPEM:       site.Advanced.Certificate.CertPEM,
			KeyPEM:        site.Advanced.Certificate.KeyPEM,
			AutoRenew:     site.Advanced.Certificate.AutoRenew,
			ForceHTTPS:    site.Advanced.Certificate.ForceHTTPS,
			HSTS:          site.Advanced.Certificate.HSTS,
			MinTLSVersion: site.Advanced.Certificate.MinTLSVersion,
			ACME: config.SiteACMEConfig{
				ProviderID:    site.Advanced.Certificate.ACME.ProviderID,
				DNSAPI:        site.Advanced.Certificate.ACME.DNSAPI,
				AccountEmail:  site.Advanced.Certificate.ACME.AccountEmail,
				Server:        site.Advanced.Certificate.ACME.Server,
				KeyType:       site.Advanced.Certificate.ACME.KeyType,
				ACMESHPath:    site.Advanced.Certificate.ACME.ACMESHPath,
				Home:          site.Advanced.Certificate.ACME.Home,
				CertDir:       site.Advanced.Certificate.ACME.CertDir,
				ReloadCommand: site.Advanced.Certificate.ACME.ReloadCommand,
				Domains:       cloneStrings(site.Advanced.Certificate.ACME.Domains),
				Env:           cloneStringMap(site.Advanced.Certificate.ACME.Env),
				Notify:        site.Advanced.Certificate.ACME.Notify,
			},
		},
		WAF: config.WAFConfig{
			PHP2Shell: config.PHP2ShellConfig{
				Enabled:               cloneBoolPtr(site.Advanced.PHP2Shell.Enabled),
				BlockUploadProgress:   site.Advanced.PHP2Shell.BlockUploadProgress,
				BlockAllMultipart:     site.Advanced.PHP2Shell.BlockAllMultipart,
				MaxParts:              site.Advanced.PHP2Shell.MaxParts,
				MaxArrayDepth:         site.Advanced.PHP2Shell.MaxArrayDepth,
				MaxEmptyFilenameParts: site.Advanced.PHP2Shell.MaxEmptyFilenameParts,
				AllowPaths:            cloneStrings(site.Advanced.PHP2Shell.AllowPaths),
			},
			WebSocketEnabled:   site.Advanced.WebSocketEnabled,
			GRPCEnabled:        site.Advanced.GRPCEnabled,
			BotEnabled:         cloneBoolPtr(site.Advanced.Protection.Bot),
			RateLimitEnabled:   cloneBoolPtr(site.Advanced.Protection.RateLimit),
			ACLEnabled:         cloneBoolPtr(site.Advanced.Protection.ACL),
			APISecurityEnabled: cloneBoolPtr(site.Advanced.Protection.APISecurity),
			AttackGuard:        site.Advanced.Protection.AttackGuard,
			Enabled:            site.WAFEnabled,
			Mode:               mode,
			ParanoiaLevel:      site.ParanoiaLevel,
			AccessLogEnabled:   cloneBoolPtr(site.Advanced.AccessLogEnabled),
			SemanticEngines: config.SemanticEngineSwitches{
				SQL:      site.Advanced.Protection.SemanticSQL,
				XSS:      site.Advanced.Protection.SemanticXSS,
				RCE:      site.Advanced.Protection.SemanticRCE,
				LFI:      site.Advanced.Protection.SemanticLFI,
				XXE:      site.Advanced.Protection.SemanticXXE,
				SSRF:     site.Advanced.Protection.SemanticSSRF,
				NoSQL:    site.Advanced.Protection.SemanticNoSQL,
				SSTI:     site.Advanced.Protection.SemanticSSTI,
				Webshell: site.Advanced.Protection.SemanticWebshell,
			},
			SemanticPolicy: config.SemanticPolicyConfig{
				DetectionBudget:       parseDuration(site.Advanced.SemanticPolicy.DetectionBudget, 0),
				BudgetExhaustedPolicy: site.Advanced.SemanticPolicy.BudgetExhaustedPolicy,
				DecodeDepth:           site.Advanced.SemanticPolicy.DecodeDepth,
				PathAllowlist:         cloneStrings(site.Advanced.SemanticPolicy.PathAllowlist),
				ParamAllowlist:        cloneStrings(site.Advanced.SemanticPolicy.ParamAllowlist),
				PromoteSeconds:        site.Advanced.SemanticPolicy.PromoteSeconds,
				AutoAgree:             site.Advanced.SemanticPolicy.AutoAgree,
				FingerprintDeny:       cloneStrings(site.Advanced.SemanticPolicy.FingerprintDeny),
				ActionThresholds:      siteSemanticActionThresholdsToConfig(site.Advanced.SemanticPolicy.ActionThresholds),
				RouteOverrides:        siteSemanticRouteOverridesToConfig(site.Advanced.SemanticPolicy.RouteOverrides),
			},
			ProtectionPolicy: config.ProtectionPolicyConfig{
				WebAttack:   site.Advanced.Policy.WebAttack,
				APISecurity: site.Advanced.Policy.APISecurity,
				BotCC:       site.Advanced.Policy.BotCC,
				ThreatIntel: site.Advanced.Policy.ThreatIntel,
			},
			Performance: config.PerformanceTuningConfig{
				MaxBodyBytes:      site.Advanced.Origin.MaxBodyBytes,
				MaxHeaderBytes:    site.Advanced.Origin.MaxHeaderSize,
				MaxOriginInflight: site.Advanced.Origin.MaxOriginInflight,
				ProxyTimeout:      timeout,
			},
			Response: config.ResponseInspectionConfig{
				Enabled:           site.Advanced.Response.Enabled,
				MaxBodyBytes:      site.Advanced.Response.MaxBodyBytes,
				SensitivePatterns: cloneStrings(site.Advanced.Response.SensitivePatterns),
				Inspection:        config.ResponseInspectionPolicy{FailMode: site.Advanced.Response.Inspection.FailMode},
				TamperKey:         site.Advanced.Response.TamperKey,
				TamperSnapshots:   siteTamperSnapshotsToConfig(site.Advanced.Response.TamperSnapshots),
			},
			HealthCheck: config.HealthCheckConfig{
				Enabled:            site.Advanced.HealthCheck.Enabled,
				Path:               site.Advanced.HealthCheck.Path,
				Interval:           parseDuration(site.Advanced.HealthCheck.Interval, 30*time.Second),
				Timeout:            parseDuration(site.Advanced.HealthCheck.Timeout, 3*time.Second),
				HealthyThreshold:   site.Advanced.HealthCheck.HealthyThreshold,
				UnhealthyThreshold: site.Advanced.HealthCheck.UnhealthyThreshold,
			},
			Rewrite:     siteRewriteToConfig(site.Advanced.Rewrite),
			CustomRules: siteCustomRulesToConfig(site.Advanced.CustomRules),
			AccessControl: config.SiteAccessControlConfig{
				AuthEnabled:           site.Advanced.AccessControl.AuthEnabled,
				WaitingRoom:           site.Advanced.AccessControl.WaitingRoom,
				DynamicGuard:          site.Advanced.AccessControl.DynamicGuard,
				TrustedCIDRs:          cloneStrings(site.Advanced.AccessControl.TrustedCIDRs),
				TrustedProxyProviders: cloneStringSlicesMap(site.Advanced.AccessControl.TrustedProxyProviders),
			},
		},
	}
}

func SitesToConfig(sites []Site) []config.SiteConfig {
	out := make([]config.SiteConfig, 0, len(sites))
	for _, site := range sites {
		out = append(out, SiteToConfig(site))
	}
	return out
}

func siteTamperSnapshotsFromConfig(snapshots []config.TamperSnapshotConfig) []SiteTamperSnapshot {
	out := make([]SiteTamperSnapshot, 0, len(snapshots))
	for _, snapshot := range snapshots {
		out = append(out, SiteTamperSnapshot{
			URL: snapshot.URL, MAC: snapshot.MAC, Size: snapshot.Size, CapturedAt: snapshot.CapturedAt,
		})
	}
	return out
}

func siteTamperSnapshotsToConfig(snapshots []SiteTamperSnapshot) []config.TamperSnapshotConfig {
	out := make([]config.TamperSnapshotConfig, 0, len(snapshots))
	for _, snapshot := range snapshots {
		out = append(out, config.TamperSnapshotConfig{
			URL: snapshot.URL, MAC: snapshot.MAC, Size: snapshot.Size, CapturedAt: snapshot.CapturedAt,
		})
	}
	return out
}

func siteSemanticActionThresholdsFromConfig(thresholds config.SemanticActionThresholds) *SiteSemanticActionThresholds {
	if thresholds.IsZero() {
		// Keep the preset untouched: an unset ladder must stay unset in storage
		// so a round trip cannot turn "inherit web_attack" into "explicit 0".
		return nil
	}
	return &SiteSemanticActionThresholds{
		Block:     thresholds.Block,
		Challenge: thresholds.Challenge,
		Log:       thresholds.Log,
	}
}

func siteSemanticActionThresholdsToConfig(thresholds *SiteSemanticActionThresholds) config.SemanticActionThresholds {
	if thresholds == nil {
		return config.SemanticActionThresholds{}
	}
	return config.SemanticActionThresholds{
		Block:     thresholds.Block,
		Challenge: thresholds.Challenge,
		Log:       thresholds.Log,
	}
}

func siteSemanticRouteOverridesFromConfig(overrides []config.SemanticRouteOverride) []SiteSemanticRouteOverride {
	if len(overrides) == 0 {
		return nil
	}
	out := make([]SiteSemanticRouteOverride, 0, len(overrides))
	for _, override := range overrides {
		out = append(out, SiteSemanticRouteOverride{
			Path:      override.Path,
			Params:    cloneStrings(override.Params),
			Block:     override.Block,
			Challenge: override.Challenge,
			Log:       override.Log,
			Action:    override.Action,
		})
	}
	return out
}

func siteSemanticRouteOverridesToConfig(overrides []SiteSemanticRouteOverride) []config.SemanticRouteOverride {
	if len(overrides) == 0 {
		return nil
	}
	out := make([]config.SemanticRouteOverride, 0, len(overrides))
	for _, override := range overrides {
		out = append(out, config.SemanticRouteOverride{
			Path:      override.Path,
			Params:    cloneStrings(override.Params),
			Block:     override.Block,
			Challenge: override.Challenge,
			Log:       override.Log,
			Action:    override.Action,
		})
	}
	return out
}

func SiteCustomRulesFromConfig(rules []config.CustomRuleConfig) []SiteCustomRule {
	return siteCustomRulesFromConfig(rules)
}

func SiteCustomRulesToConfig(rules []SiteCustomRule) []config.CustomRuleConfig {
	return siteCustomRulesToConfig(rules)
}

func RulesFromSiteCustomRules(siteID string, rules []SiteCustomRule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, Rule{
			ID:          rule.ID,
			SiteID:      siteID,
			Name:        rule.Name,
			Description: rule.Description,
			Pattern:     rule.Pattern,
			Location:    rule.Location,
			Action:      rule.Action,
			Severity:    rule.Severity,
			Enabled:     rule.Enabled,
			Priority:    rule.Priority,
		})
	}
	return out
}

func siteCustomRulesFromConfig(rules []config.CustomRuleConfig) []SiteCustomRule {
	out := make([]SiteCustomRule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, SiteCustomRule{
			ID:          rule.ID,
			Name:        rule.Name,
			Description: rule.Description,
			Pattern:     rule.Pattern,
			Location:    rule.Location,
			Action:      rule.Action,
			Severity:    rule.Severity,
			Enabled:     rule.Enabled,
			Priority:    rule.Priority,
		})
	}
	return out
}

func siteCustomRulesToConfig(rules []SiteCustomRule) []config.CustomRuleConfig {
	out := make([]config.CustomRuleConfig, 0, len(rules))
	for _, rule := range rules {
		out = append(out, config.CustomRuleConfig{
			ID:          rule.ID,
			Name:        rule.Name,
			Description: rule.Description,
			Pattern:     rule.Pattern,
			Location:    rule.Location,
			Action:      rule.Action,
			Severity:    rule.Severity,
			Enabled:     rule.Enabled,
			Priority:    rule.Priority,
		})
	}
	return out
}

func siteRewriteToConfig(rules []SiteRewriteRule) []config.RewriteRuleConfig {
	out := make([]config.RewriteRuleConfig, 0, len(rules))
	for _, rule := range rules {
		out = append(out, config.RewriteRuleConfig{
			ID:           rule.ID,
			Pattern:      rule.Pattern,
			Replacement:  rule.Replacement,
			RedirectCode: rule.RedirectCode,
			Enabled:      rule.Enabled,
		})
	}
	return out
}

func siteRewriteFromConfig(rules []config.RewriteRuleConfig) []SiteRewriteRule {
	out := make([]SiteRewriteRule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, SiteRewriteRule{
			ID:           rule.ID,
			Pattern:      rule.Pattern,
			Replacement:  rule.Replacement,
			RedirectCode: rule.RedirectCode,
			Enabled:      rule.Enabled,
		})
	}
	return out
}

func cloneStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func cloneStringSlicesMap(values map[string][]string) map[string][]string {
	if values == nil {
		return map[string][]string{}
	}
	out := make(map[string][]string, len(values))
	for key, entries := range values {
		out[key] = cloneStrings(entries)
	}
	return out
}

func parseDuration(value string, fallback time.Duration) time.Duration {
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func cloneBoolPtr(value *bool) *bool {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
