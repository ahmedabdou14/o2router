import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getApiBaseUrl } from "@/lib/utils/port";
import {
	Activity,
	AlertTriangle,
	CheckCircle2,
	Clock,
	GitBranch,
	Layers,
	RefreshCw,
	ShieldCheck,
	XCircle,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

type BreakerState = "closed" | "open" | "half_open";

interface EndpointSnapshot {
	provider: string;
	model: string;
	state: BreakerState;
	ewma_latency_ms: number;
	ewma_error_rate: number;
	consecutive_failures: number;
	total_requests: number;
	total_failures: number;
	opened_until?: string;
	last_error?: string;
}

interface RoutingStatus {
	enabled: boolean;
	max_chain?: number;
	first_token_timeout_ms?: number;
	presets?: string[];
	zdr_providers?: string[];
	routed_total?: number;
	fallbacks_configured?: number;
	circuit_rejects_total?: number;
	endpoints?: EndpointSnapshot[];
}

interface O2RouterStatusResponse {
	version?: string;
	modules?: {
		routing?: RoutingStatus;
	};
}

const SAMPLE_ROUTING_CONFIG = `plugins:
  routing:
    enabled: true
    max_chain: 5
    first_token_timeout: 15s
    zdr_providers: [anthropic, bedrock]
    presets:
      fast:
        models: [openai/gpt-4o-mini, anthropic/claude-3-5-haiku]
    circuit_breaker:
      failure_threshold: 5
      cooldown: 30s`;

const STATE_SORT_ORDER: Record<BreakerState, number> = {
	open: 0,
	half_open: 1,
	closed: 2,
};

function formatLatency(ms: number): string {
	if (!Number.isFinite(ms) || ms <= 0) {
		return "-";
	}
	if (ms >= 1000) {
		return `${(ms / 1000).toFixed(2)} s`;
	}
	return `${Math.round(ms)} ms`;
}

function formatErrorRate(rate: number): string {
	if (!Number.isFinite(rate) || rate < 0) {
		return "0.0%";
	}
	return `${(rate * 100).toFixed(1)}%`;
}

function formatOpenedUntil(iso?: string): string | null {
	if (!iso) {
		return null;
	}
	const dt = new Date(iso);
	if (Number.isNaN(dt.getTime())) {
		return null;
	}
	return dt.toLocaleTimeString();
}

export default function CircuitBreakerView() {
	const [routing, setRouting] = useState<RoutingStatus | null>(null);
	const [loading, setLoading] = useState(true);
	const [refreshing, setRefreshing] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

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
				setRouting(null);
				setError(null);
				setLastUpdated(new Date());
				return;
			}
			if (!res.ok) {
				throw new Error(`Status endpoint returned HTTP ${res.status}`);
			}
			const data = (await res.json()) as O2RouterStatusResponse;
			setRouting(data?.modules?.routing ?? null);
			setError(null);
			setLastUpdated(new Date());
		} catch (err) {
			if (err instanceof DOMException && err.name === "AbortError") {
				return;
			}
			setError(err instanceof Error ? err.message : "Failed to load routing and circuit breaker status.");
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

	const sortedEndpoints = useMemo(() => {
		const list = routing?.endpoints ?? [];
		return [...list].sort((a, b) => {
			const sa = STATE_SORT_ORDER[a.state] ?? 3;
			const sb = STATE_SORT_ORDER[b.state] ?? 3;
			if (sa !== sb) {
				return sa - sb;
			}
			const provCmp = a.provider.localeCompare(b.provider);
			return provCmp !== 0 ? provCmp : a.model.localeCompare(b.model);
		});
	}, [routing?.endpoints]);

	const stateCounts = useMemo(() => {
		let closed = 0;
		let open = 0;
		let halfOpen = 0;
		for (const ep of sortedEndpoints) {
			if (ep.state === "open") {
				open++;
			} else if (ep.state === "half_open") {
				halfOpen++;
			} else {
				closed++;
			}
		}
		return { closed, open, halfOpen };
	}, [sortedEndpoints]);

	if (loading) {
		return (
			<div className="mx-auto w-full max-w-7xl space-y-6">
				<div className="flex items-center justify-between">
					<div className="space-y-2">
						<Skeleton className="h-7 w-72" />
						<Skeleton className="h-4 w-96" />
					</div>
					<Skeleton className="h-8 w-24" />
				</div>
				<div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
					{Array.from({ length: 4 }).map((_, idx) => (
						<Skeleton key={idx} className="h-28 w-full" />
					))}
				</div>
				<Skeleton className="h-72 w-full" />
			</div>
		);
	}

	const isEnabled = Boolean(routing?.enabled);
	const presets = routing?.presets ?? [];
	const zdrProviders = routing?.zdr_providers ?? [];
	const routedTotal = routing?.routed_total ?? 0;
	const fallbacksConfigured = routing?.fallbacks_configured ?? 0;
	const circuitRejectsTotal = routing?.circuit_rejects_total ?? 0;
	const maxChain = routing?.max_chain ?? 0;
	const ttftMs = routing?.first_token_timeout_ms ?? 0;

	return (
		<div className="mx-auto w-full max-w-7xl space-y-6">
			<div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
				<div className="space-y-1">
					<div className="flex flex-wrap items-center gap-2">
						<h1 className="text-xl font-semibold tracking-tight">Smart Routing &amp; Circuit Breaker</h1>
						{isEnabled ? (
							<>
								<Badge
									variant="outline"
									className="border-chart-success/30 bg-chart-success/10 text-chart-success-ink"
								>
									<Activity className="size-3" />
									Active
								</Badge>
								{stateCounts.open > 0 && (
									<Badge
										variant="outline"
										className="border-chart-error/30 bg-chart-error/10 text-chart-error-ink"
									>
										<XCircle className="size-3" />
										{stateCounts.open} Open
									</Badge>
								)}
								{stateCounts.halfOpen > 0 && (
									<Badge
										variant="outline"
										className="border-chart-warning/30 bg-chart-warning/10 text-chart-warning-ink"
									>
										<Clock className="size-3" />
										{stateCounts.halfOpen} Half-Open
									</Badge>
								)}
							</>
						) : (
							<Badge variant="outline" className="border-border bg-muted text-muted-foreground">
								Disabled
							</Badge>
						)}
					</div>
					<p className="text-muted-foreground text-sm">
						Fallback chains, named <code className="font-mono text-xs">@preset/*</code> profiles, ZDR filtering, and live
						EWMA circuit breaker state per provider and model.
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
					<AlertTitle>Unable to fetch routing status</AlertTitle>
					<AlertDescription>{error}</AlertDescription>
				</Alert>
			)}

			{!isEnabled ? (
				<Card>
					<CardHeader>
						<CardTitle className="flex items-center gap-2 text-base">
							<GitBranch className="text-muted-foreground size-4" />
							O2 Router Smart Routing Is Not Enabled
						</CardTitle>
						<CardDescription>
							Enable the built-in routing plugin in your local <code className="font-mono text-xs">o2router.yaml</code>{" "}
							configuration to activate request-level fallback chains, presets, ZDR enforcement, and adaptive circuit breaking.
						</CardDescription>
					</CardHeader>
					<CardContent>
						<pre className="bg-muted/50 overflow-x-auto rounded-sm border p-4 font-mono text-xs leading-relaxed">
							{SAMPLE_ROUTING_CONFIG}
						</pre>
					</CardContent>
				</Card>
			) : (
				<>
					<div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Routed Requests</CardDescription>
								<CardTitle className="font-mono text-2xl tabular-nums">{routedTotal.toLocaleString()}</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs">
								Max chain: {maxChain} · TTFT cutoff: {ttftMs > 0 ? formatLatency(ttftMs) : "Off"}
							</CardContent>
						</Card>

						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Fallback Chains Applied</CardDescription>
								<CardTitle className="font-mono text-2xl tabular-nums">
									{fallbacksConfigured.toLocaleString()}
								</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs">
								Requests armed with multi-endpoint failovers
							</CardContent>
						</Card>

						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Circuit Rejections</CardDescription>
								<CardTitle
									className={`font-mono text-2xl tabular-nums ${
										circuitRejectsTotal > 0 ? "text-chart-error-ink" : ""
									}`}
								>
									{circuitRejectsTotal.toLocaleString()}
								</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs">
								Short-circuited when all candidates were open
							</CardContent>
						</Card>

						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Tracked Endpoints</CardDescription>
								<CardTitle className="font-mono text-2xl tabular-nums">
									{sortedEndpoints.length.toLocaleString()}
								</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs tabular-nums">
								{stateCounts.closed} closed · {stateCounts.open} open · {stateCounts.halfOpen} half-open
							</CardContent>
						</Card>
					</div>

					<div className="grid gap-4 md:grid-cols-2">
						<Card className="gap-3 py-5">
							<CardHeader className="pb-0">
								<CardTitle className="flex items-center gap-2 text-sm font-semibold">
									<Layers className="text-muted-foreground size-4" />
									Configured Presets
								</CardTitle>
								<CardDescription>
									Selectable via <code className="font-mono text-xs">model: "@preset/&lt;name&gt;"</code>.
								</CardDescription>
							</CardHeader>
							<CardContent>
								{presets.length === 0 ? (
									<p className="text-muted-foreground text-xs">No routing presets configured.</p>
								) : (
									<div className="flex flex-wrap gap-1.5">
										{presets.map((preset) => (
											<Badge key={preset} variant="secondary" className="font-mono text-xs">
												@preset/{preset}
											</Badge>
										))}
									</div>
								)}
							</CardContent>
						</Card>

						<Card className="gap-3 py-5">
							<CardHeader className="pb-0">
								<CardTitle className="flex items-center gap-2 text-sm font-semibold">
									<ShieldCheck className="text-muted-foreground size-4" />
									Zero-Data-Retention (ZDR) Providers
								</CardTitle>
								<CardDescription>
									Eligible when requests specify <code className="font-mono text-xs">data_collection: "deny"</code>.
								</CardDescription>
							</CardHeader>
							<CardContent>
								{zdrProviders.length === 0 ? (
									<p className="text-muted-foreground text-xs">No ZDR providers configured.</p>
								) : (
									<div className="flex flex-wrap gap-1.5">
										{zdrProviders.map((provider) => (
											<Badge
												key={provider}
												variant="outline"
												className="border-chart-info/30 bg-chart-info/10 text-chart-info-ink font-mono text-xs"
											>
												{provider}
											</Badge>
										))}
									</div>
								)}
							</CardContent>
						</Card>
					</div>

					<Card>
						<CardHeader>
							<CardTitle className="text-base">Live Endpoint Health &amp; Circuit Breakers</CardTitle>
							<CardDescription>
								Exponentially weighted moving average (EWMA) latency, error rate, and breaker state per provider/model.
							</CardDescription>
						</CardHeader>
						<CardContent>
							{sortedEndpoints.length === 0 ? (
								<p className="text-muted-foreground py-8 text-center text-sm">
									No upstream provider/model outcomes recorded yet. Send an inference request to populate live metrics.
								</p>
							) : (
								<div className="rounded-sm border">
									<Table>
										<TableHeader>
											<TableRow>
												<TableHead>Provider / Model</TableHead>
												<TableHead>Circuit State</TableHead>
												<TableHead className="text-right">EWMA Latency</TableHead>
												<TableHead className="text-right">EWMA Error Rate</TableHead>
												<TableHead className="text-right">Requests / Failures</TableHead>
												<TableHead>Last Error</TableHead>
											</TableRow>
										</TableHeader>
										<TableBody>
											{sortedEndpoints.map((ep) => {
												const openedUntil = formatOpenedUntil(ep.opened_until);
												return (
													<TableRow key={`${ep.provider}/${ep.model}`}>
														<TableCell>
															<div className="flex items-center gap-2">
																<Badge variant="outline" className="font-mono text-xs">
																	{ep.provider}
																</Badge>
																<span className="font-mono text-xs font-medium">{ep.model}</span>
															</div>
														</TableCell>
														<TableCell>
															<div className="flex flex-wrap items-center gap-2">
																{ep.state === "closed" && (
																	<Badge
																		variant="outline"
																		className="border-chart-success/30 bg-chart-success/10 text-chart-success-ink"
																	>
																		<CheckCircle2 className="size-3" />
																		Closed
																	</Badge>
																)}
																{ep.state === "open" && (
																	<Badge
																		variant="outline"
																		className="border-chart-error/30 bg-chart-error/10 text-chart-error-ink"
																	>
																		<XCircle className="size-3" />
																		Open
																	</Badge>
																)}
																{ep.state === "half_open" && (
																	<Badge
																		variant="outline"
																		className="border-chart-warning/30 bg-chart-warning/10 text-chart-warning-ink"
																	>
																		<Clock className="size-3" />
																		Half-Open
																	</Badge>
																)}
																{ep.state === "open" && openedUntil && (
																	<span className="text-muted-foreground font-mono text-xs tabular-nums">
																		until {openedUntil}
																	</span>
																)}
															</div>
														</TableCell>
														<TableCell className="text-right font-mono text-xs tabular-nums">
															{formatLatency(ep.ewma_latency_ms)}
														</TableCell>
														<TableCell className="text-right font-mono text-xs tabular-nums">
															<span
																className={
																	ep.ewma_error_rate >= 0.25
																		? "text-chart-error-ink font-medium"
																		: ep.ewma_error_rate > 0.05
																			? "text-chart-warning-ink font-medium"
																			: ""
																}
															>
																{formatErrorRate(ep.ewma_error_rate)}
															</span>
														</TableCell>
														<TableCell className="text-right font-mono text-xs tabular-nums">
															<span>{ep.total_requests.toLocaleString()}</span>
															<span className="text-muted-foreground"> / </span>
															<span className={ep.total_failures > 0 ? "text-chart-error-ink" : "text-muted-foreground"}>
																{ep.total_failures.toLocaleString()}
															</span>
															{ep.consecutive_failures > 0 && (
																<span className="text-chart-warning-ink ml-1.5">
																	({ep.consecutive_failures} streak)
																</span>
															)}
														</TableCell>
														<TableCell className="text-muted-foreground max-w-64 truncate font-mono text-xs">
															{ep.last_error ? (
																<span title={ep.last_error} className="text-foreground">
																	{ep.last_error}
																</span>
															) : (
																"-"
															)}
														</TableCell>
													</TableRow>
												);
											})}
										</TableBody>
									</Table>
								</div>
							)}
						</CardContent>
					</Card>
				</>
			)}
		</div>
	);
}
