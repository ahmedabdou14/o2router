import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { withBasePath } from "@/lib/utils/basePath";
import { getApiBaseUrl } from "@/lib/utils/port";
import {
	AlertTriangle,
	Check,
	Copy,
	Globe,
	Image,
	Moon,
	Palette,
	RefreshCw,
	ShieldCheck,
	Sun,
	WifiOff,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";

interface BrandingStatus {
	enabled: boolean;
	title?: string;
	mode?: string;
	custom_logo_light?: boolean;
	custom_logo_dark?: boolean;
	custom_icon_light?: boolean;
	custom_icon_dark?: boolean;
	custom_favicon?: boolean;
	accent_color_light?: string;
	accent_color_dark?: string;
	has_custom_css?: boolean;
	air_gap_ui?: boolean;
	air_gap_rss_blocked?: boolean;
	host_preset_count?: number;
}

interface O2RouterStatusResponse {
	version?: string;
	ui_modules?: {
		branding?: BrandingStatus;
	};
}

const SAMPLE_BRANDING_CONFIG = `# o2router-ui.yaml. air_gap_ui is on unless set to false.
branding:
  title: "Acme AI Gateway"
  logo_light: "/etc/o2router/branding/logo-light.svg"
  logo_dark: "/etc/o2router/branding/logo-dark.svg"
  icon_light: "/etc/o2router/branding/icon-light.svg"
  icon_dark: "/etc/o2router/branding/icon-dark.svg"
  favicon: "/etc/o2router/branding/favicon.ico"
  accent_color_light: "#155e47"
  accent_color_dark: "#75c9a8"
  custom_css: "/etc/o2router/branding/theme.css"
  # Optional per-domain brand presets matched on the request Host header:
  # hosts:
  #   acme.example.com:
  #     title: "Acme AI"
  #     accent_color_light: "#1d4ed8"
  #     accent_color_dark: "#93c5fd"
  # Set true to restore stock Bifrost logos and title untouched:
  # use_stock_brand: true`;

function modeLabel(mode: string): string {
	switch (mode) {
		case "custom":
			return "Custom Brand";
		case "stock_bifrost":
			return "Stock Bifrost";
		default:
			return "O2 Router Default";
	}
}

function slotBadgeLabel(mode: string, isCustom: boolean): string {
	if (mode === "stock_bifrost") {
		return "Stock";
	}
	return isCustom ? "Custom" : "O2 Router Default";
}

function slotBadgeClass(mode: string, isCustom: boolean): string {
	if (mode === "stock_bifrost") {
		return "border-border bg-muted text-muted-foreground";
	}
	if (isCustom) {
		return "border-chart-info/30 bg-chart-info/10 text-chart-info-ink";
	}
	return "border-chart-success/30 bg-chart-success/10 text-chart-success-ink";
}

export default function BrandingView() {
	const [branding, setBranding] = useState<BrandingStatus | null>(null);
	const [loading, setLoading] = useState(true);
	const [refreshing, setRefreshing] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
	const [copied, setCopied] = useState(false);

	const fetchStatus = useCallback(async (signal?: AbortSignal, isManual = false) => {
		if (isManual) {
			setRefreshing(true);
		}
		try {
			const res = await fetch(`${getApiBaseUrl()}/o2router/status`, {
				credentials: "include",
				cache: "no-store",
				signal,
			});
			if (res.status === 404) {
				setBranding(null);
				setError(null);
				setLastUpdated(new Date());
				return;
			}
			if (!res.ok) {
				throw new Error(`Status endpoint returned HTTP ${res.status}`);
			}
			const data = (await res.json()) as O2RouterStatusResponse;
			setBranding(data?.ui_modules?.branding ?? null);
			setError(null);
			setLastUpdated(new Date());
		} catch (err) {
			if (err instanceof DOMException && err.name === "AbortError") {
				return;
			}
			setError(err instanceof Error ? err.message : "Failed to load branding status.");
		} finally {
			setLoading(false);
			setRefreshing(false);
		}
	}, []);

	useEffect(() => {
		const controller = new AbortController();
		void fetchStatus(controller.signal);
		return () => controller.abort();
	}, [fetchStatus]);

	const handleCopyConfig = useCallback(async () => {
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(SAMPLE_BRANDING_CONFIG);
				setCopied(true);
				window.setTimeout(() => setCopied(false), 2000);
			}
		} catch {
			setCopied(false);
		}
	}, []);

	if (loading) {
		return (
			<div className="mx-auto w-full max-w-7xl space-y-6">
				<div className="flex items-center justify-between">
					<div className="space-y-2">
						<Skeleton className="h-7 w-64" />
						<Skeleton className="h-4 w-96" />
					</div>
					<Skeleton className="h-8 w-24" />
				</div>
				<div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
					{Array.from({ length: 4 }).map((_, idx) => (
						<Skeleton key={idx} className="h-28 w-full" />
					))}
				</div>
				<Skeleton className="h-64 w-full" />
			</div>
		);
	}

	const mode = branding?.mode ?? (branding?.enabled === false ? "stock_bifrost" : "o2router_default");
	const title = branding?.title ?? (mode === "stock_bifrost" ? "Bifrost" : "O2 Router");
	const isCustomLogoLight = Boolean(branding?.custom_logo_light);
	const isCustomLogoDark = Boolean(branding?.custom_logo_dark);
	const isCustomIconLight = Boolean(branding?.custom_icon_light);
	const isCustomIconDark = Boolean(branding?.custom_icon_dark);
	const isCustomFavicon = Boolean(branding?.custom_favicon);
	const customAssetCount = [
		isCustomLogoLight,
		isCustomLogoDark,
		isCustomIconLight,
		isCustomIconDark,
		isCustomFavicon,
	].filter(Boolean).length;
	const accentSwatches = [
		{ label: "Light", color: branding?.accent_color_light ?? "" },
		{ label: "Dark", color: branding?.accent_color_dark ?? "" },
	].filter((s) => s.color);
	const hasCustomCSS = Boolean(branding?.has_custom_css);
	const airGapUI = Boolean(branding?.air_gap_ui);
	const airGapRSSBlocked = Boolean(branding?.air_gap_rss_blocked);
	const hostPresetCount = branding?.host_preset_count ?? 0;

	const logoLightSrc = withBasePath("/bifrost-logo.webp");
	const logoDarkSrc = withBasePath("/bifrost-logo-dark.webp");
	const iconLightSrc = withBasePath("/bifrost-icon.webp");
	const iconDarkSrc = withBasePath("/bifrost-icon-dark.webp");
	const faviconSrc = withBasePath("/favicon.ico");

	return (
		<div className="mx-auto w-full max-w-7xl space-y-6">
			<div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
				<div className="space-y-1">
					<div className="flex flex-wrap items-center gap-2">
						<h1 className="text-xl font-semibold tracking-tight">Whitelabeling &amp; Branding</h1>
						<Badge
							variant="outline"
							className={
								mode === "custom"
									? "border-chart-info/30 bg-chart-info/10 text-chart-info-ink"
									: mode === "stock_bifrost"
										? "border-border bg-muted text-muted-foreground"
										: "border-chart-success/30 bg-chart-success/10 text-chart-success-ink"
							}
						>
							<Palette className="size-3" />
							{modeLabel(mode)}
						</Badge>
						{airGapUI && (
							<Badge variant="outline" className="border-chart-success/30 bg-chart-success/10 text-chart-success-ink">
								<WifiOff className="size-3" />
								Air-Gap UI
							</Badge>
						)}
						{hostPresetCount > 0 && (
							<Badge variant="outline" className="border-chart-info/30 bg-chart-info/10 text-chart-info-ink">
								<Globe className="size-3" />
								{hostPresetCount} {hostPresetCount === 1 ? "Host Preset" : "Host Presets"}
							</Badge>
						)}
						{hasCustomCSS && (
							<Badge variant="secondary" className="font-mono text-xs">
								Custom CSS
							</Badge>
						)}
					</div>
					<p className="text-muted-foreground text-sm">
						Declarative logo, icon, favicon, title, accent color, and air-gap HTML shell controls served directly from the
						O2 Router gateway binary.
					</p>
				</div>

				<div className="flex items-center gap-3 self-start">
					{lastUpdated && (
						<span className="text-muted-foreground text-xs tabular-nums">
							Updated {lastUpdated.toLocaleTimeString()}
						</span>
					)}
					<Button
						variant="outline"
						size="sm"
						onClick={() => void fetchStatus(undefined, true)}
						disabled={refreshing}
					>
						<RefreshCw className={`size-3.5 ${refreshing ? "animate-spin" : ""}`} />
						Refresh
					</Button>
				</div>
			</div>

			{error && (
				<Alert variant="destructive">
					<AlertTriangle className="size-4" />
					<AlertTitle>Unable to fetch branding status</AlertTitle>
					<AlertDescription>{error}</AlertDescription>
				</Alert>
			)}

			<div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
				<Card className="gap-2 py-5">
					<CardHeader className="pb-0">
						<CardDescription>Product Title</CardDescription>
						<CardTitle className="truncate text-2xl">{title}</CardTitle>
					</CardHeader>
					<CardContent className="text-muted-foreground text-xs">
						Applied to HTML document title and pre-hydration shell
					</CardContent>
				</Card>

				<Card className="gap-2 py-5">
					<CardHeader className="pb-0">
						<CardDescription>Brand Mode</CardDescription>
						<CardTitle className="font-mono text-2xl">{mode}</CardTitle>
					</CardHeader>
					<CardContent className="text-muted-foreground text-xs">
						{mode === "stock_bifrost"
							? "Serving stock Bifrost assets untouched"
							: customAssetCount > 0
								? `${customAssetCount} of 5 asset slots customized`
								: "Serving embedded O2 Router SVG marks"}
						{hostPresetCount > 0
							? ` (${hostPresetCount} host ${hostPresetCount === 1 ? "preset" : "presets"} active)`
							: ""}
					</CardContent>
				</Card>

				<Card className="gap-2 py-5">
					<CardHeader className="pb-0">
						<CardDescription>Accent Color</CardDescription>
						<CardTitle className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-lg">
							{accentSwatches.length > 0 ? (
								accentSwatches.map((s) => (
									<span key={s.label} className="flex min-w-0 items-center gap-2">
										<span
											aria-hidden="true"
											className="size-5 shrink-0 rounded-sm border shadow-xs"
											style={{ backgroundColor: s.color }}
										/>
										<span className="text-muted-foreground text-xs font-medium">{s.label}</span>
										<span className="truncate font-mono text-base">{s.color}</span>
									</span>
								))
							) : (
								<span className="text-muted-foreground text-base font-medium">Theme Default</span>
							)}
						</CardTitle>
					</CardHeader>
					<CardContent className="text-muted-foreground text-xs">
						{hasCustomCSS ? "Additional custom CSS stylesheet injected" : "No custom CSS file configured"}
					</CardContent>
				</Card>

				<Card className="gap-2 py-5">
					<CardHeader className="pb-0">
						<CardDescription>Air-Gap UI Mode</CardDescription>
						<CardTitle className="flex items-center gap-2 text-2xl">
							{airGapUI ? (
								<>
									<ShieldCheck className="text-chart-success-ink size-5" />
									<span>Enabled</span>
								</>
							) : (
								<span className="text-muted-foreground">Off</span>
							)}
						</CardTitle>
					</CardHeader>
					<CardContent className="text-muted-foreground space-y-1 text-xs">
						<div>
							{airGapUI
								? "External preconnects, release checks, and Monaco CDN blocked"
								: "Remove air_gap_ui: false from o2router-ui.yaml to block external preconnects, release checks, and RSS feeds"}
						</div>
						{(airGapUI || airGapRSSBlocked) && (
							<div className="font-mono text-[11px]">
								RSS feeds (/api/rss/*): {airGapRSSBlocked ? "blocked" : "passthrough"}
							</div>
						)}
					</CardContent>
				</Card>
			</div>

			<Card>
				<CardHeader>
					<CardTitle className="flex items-center gap-2 text-base">
						<Image className="text-muted-foreground size-4" />
						Live Brand Asset Previews
					</CardTitle>
					<CardDescription>
						Assets currently served on <code className="font-mono text-xs">/bifrost-logo*.webp</code>,{" "}
						<code className="font-mono text-xs">/bifrost-icon*.webp</code>, and{" "}
						<code className="font-mono text-xs">/favicon.ico</code>. All local files are preloaded in memory at startup.
					</CardDescription>
				</CardHeader>
				<CardContent className="space-y-4">
					<div className="grid gap-4 md:grid-cols-2">
						<div className="space-y-3 rounded-sm border border-zinc-200 bg-zinc-50 p-4 text-zinc-900">
							<div className="flex items-center justify-between">
								<div className="flex items-center gap-1.5 text-xs font-medium text-zinc-700">
									<Sun className="size-3.5" />
									Light Mode Assets
								</div>
								<span className="font-mono text-[11px] text-zinc-500">Sidebar &amp; Login</span>
							</div>

							<div className="grid gap-3 sm:grid-cols-[1fr_auto]">
								<div className="flex flex-col justify-between gap-2 rounded-sm border border-zinc-200 bg-white p-3">
									<div className="flex items-center justify-between gap-2">
										<span className="font-mono text-[11px] text-zinc-500">/bifrost-logo.webp</span>
										<Badge variant="outline" className={slotBadgeClass(mode, isCustomLogoLight)}>
											{slotBadgeLabel(mode, isCustomLogoLight)}
										</Badge>
									</div>
									<div className="flex h-12 items-center">
										<img
											src={logoLightSrc}
											alt={`${title} light logo`}
											className="h-8 w-auto max-w-[180px] object-contain"
										/>
									</div>
								</div>

								<div className="flex flex-col justify-between gap-2 rounded-sm border border-zinc-200 bg-white p-3 sm:min-w-36">
									<div className="flex items-center justify-between gap-2">
										<span className="font-mono text-[11px] text-zinc-500">Icon</span>
										<Badge variant="outline" className={slotBadgeClass(mode, isCustomIconLight)}>
											{slotBadgeLabel(mode, isCustomIconLight)}
										</Badge>
									</div>
									<div className="flex h-12 items-center">
										<img
											src={iconLightSrc}
											alt={`${title} light icon`}
											className="size-8 object-contain"
										/>
									</div>
								</div>
							</div>
						</div>

						<div className="space-y-3 rounded-sm border border-zinc-800 bg-zinc-950 p-4 text-zinc-100">
							<div className="flex items-center justify-between">
								<div className="flex items-center gap-1.5 text-xs font-medium text-zinc-300">
									<Moon className="size-3.5" />
									Dark Mode Assets
								</div>
								<span className="font-mono text-[11px] text-zinc-400">Sidebar &amp; Login</span>
							</div>

							<div className="grid gap-3 sm:grid-cols-[1fr_auto]">
								<div className="flex flex-col justify-between gap-2 rounded-sm border border-zinc-800 bg-zinc-900 p-3">
									<div className="flex items-center justify-between gap-2">
										<span className="font-mono text-[11px] text-zinc-400">/bifrost-logo-dark.webp</span>
										<Badge variant="outline" className={slotBadgeClass(mode, isCustomLogoDark)}>
											{slotBadgeLabel(mode, isCustomLogoDark)}
										</Badge>
									</div>
									<div className="flex h-12 items-center">
										<img
											src={logoDarkSrc}
											alt={`${title} dark logo`}
											className="h-8 w-auto max-w-[180px] object-contain"
										/>
									</div>
								</div>

								<div className="flex flex-col justify-between gap-2 rounded-sm border border-zinc-800 bg-zinc-900 p-3 sm:min-w-36">
									<div className="flex items-center justify-between gap-2">
										<span className="font-mono text-[11px] text-zinc-400">Icon</span>
										<Badge variant="outline" className={slotBadgeClass(mode, isCustomIconDark)}>
											{slotBadgeLabel(mode, isCustomIconDark)}
										</Badge>
									</div>
									<div className="flex h-12 items-center">
										<img
											src={iconDarkSrc}
											alt={`${title} dark icon`}
											className="size-8 object-contain"
										/>
									</div>
								</div>
							</div>
						</div>
					</div>

					<div className="bg-muted/30 flex flex-wrap items-center justify-between gap-3 rounded-sm border px-4 py-3">
						<div className="flex items-center gap-3">
							<img src={faviconSrc} alt={`${title} favicon`} className="size-8 object-contain" />
							<div className="space-y-0.5">
								<div className="text-xs font-medium">Browser Favicon</div>
								<div className="text-muted-foreground font-mono text-[11px]">/favicon.ico</div>
							</div>
						</div>
						<Badge variant="outline" className={slotBadgeClass(mode, isCustomFavicon)}>
							{slotBadgeLabel(mode, isCustomFavicon)}
						</Badge>
					</div>
				</CardContent>
			</Card>

			<Card>
				<CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
					<div className="space-y-1">
						<CardTitle className="text-base">Declarative Configuration</CardTitle>
						<CardDescription>
							Configure whitelabel branding in your local <code className="font-mono text-xs">o2router-ui.yaml</code> file and
							restart o2router-ui. Filesystem paths are never exposed by the status API.
						</CardDescription>
					</div>
					<Button variant="outline" size="sm" onClick={() => void handleCopyConfig()} className="self-start">
						{copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
						{copied ? "Copied" : "Copy YAML"}
					</Button>
				</CardHeader>
				<CardContent className="space-y-3">
					<pre className="bg-muted/50 overflow-x-auto rounded-sm border p-4 font-mono text-xs leading-relaxed">
						{SAMPLE_BRANDING_CONFIG}
					</pre>
					<p className="text-muted-foreground text-xs">
						Supported asset formats: <span className="font-mono">SVG</span>, <span className="font-mono">PNG</span>,{" "}
						<span className="font-mono">WebP</span>, <span className="font-mono">JPEG</span>, and{" "}
						<span className="font-mono">ICO</span> (max 1 MiB per asset; max 64 KiB for custom CSS).
					</p>
				</CardContent>
			</Card>
		</div>
	);
}
