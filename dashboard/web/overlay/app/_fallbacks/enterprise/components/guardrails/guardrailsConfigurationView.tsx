import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getApiBaseUrl } from "@/lib/utils/port";
import { AlertTriangle, Lock, RefreshCw, ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

interface PiiStatus {
	enabled: boolean;
	mode?: string;
	backend?: string;
	fail_closed?: boolean;
	max_chars?: number;
	entities?: string[];
	requests_checked_total?: number;
	entities_masked_total?: number;
	requests_blocked_total?: number;
	analyzer_errors_total?: number;
	entity_counts?: Record<string, number>;
}

interface O2RouterStatusResponse {
	version?: string;
	modules?: {
		pii?: PiiStatus;
	};
}

const SAMPLE_PII_CONFIG = `plugins:
  pii:
    enabled: true
    mode: mask_restore # or "block"
    backend: regex     # or "presidio"
    fail_closed: true`;

export default function GuardrailsConfigurationView() {
	const [pii, setPii] = useState<PiiStatus | null>(null);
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
				setPii(null);
				setError(null);
				setLastUpdated(new Date());
				return;
			}
			if (!res.ok) {
				throw new Error(`Status endpoint returned HTTP ${res.status}`);
			}
			const data = (await res.json()) as O2RouterStatusResponse;
			setPii(data?.modules?.pii ?? null);
			setError(null);
			setLastUpdated(new Date());
		} catch (err) {
			if (err instanceof DOMException && err.name === "AbortError") {
				return;
			}
			setError(err instanceof Error ? err.message : "Failed to load PII guardrails status.");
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

	const entityRows = useMemo(() => {
		if (!pii) {
			return [];
		}
		const counts = pii.entity_counts ?? {};
		const names = new Set<string>(pii.entities ?? []);
		for (const key of Object.keys(counts)) {
			names.add(key);
		}
		const configuredSet = new Set(pii.entities ?? []);
		return Array.from(names)
			.map((entity) => ({
				entity,
				count: counts[entity] ?? 0,
				configured: configuredSet.has(entity),
			}))
			.sort((a, b) => b.count - a.count || a.entity.localeCompare(b.entity));
	}, [pii]);

	if (loading) {
		return (
			<div className="mx-auto w-full max-w-7xl space-y-6">
				<div className="flex items-center justify-between">
					<div className="space-y-2">
						<Skeleton className="h-7 w-56" />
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

	const isEnabled = Boolean(pii?.enabled);
	const mode = pii?.mode ?? "mask_restore";
	const isBlockMode = mode === "block";
	const backend = pii?.backend ?? "regex";
	const failClosed = pii?.fail_closed ?? true;
	const checkedTotal = pii?.requests_checked_total ?? 0;
	const maskedTotal = pii?.entities_masked_total ?? 0;
	const blockedTotal = pii?.requests_blocked_total ?? 0;
	const errorsTotal = pii?.analyzer_errors_total ?? 0;

	return (
		<div className="mx-auto w-full max-w-7xl space-y-6">
			<div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
				<div className="space-y-1">
					<div className="flex flex-wrap items-center gap-2">
						<h1 className="text-xl font-semibold tracking-tight">PII &amp; Guardrails</h1>
						{isEnabled ? (
							<>
								<Badge
									variant="outline"
									className="border-chart-success/30 bg-chart-success/10 text-chart-success-ink"
								>
									<ShieldCheck className="size-3" />
									Active
								</Badge>
								<Badge
									variant="outline"
									className={
										isBlockMode
											? "border-chart-warning/30 bg-chart-warning/10 text-chart-warning-ink"
											: "border-chart-info/30 bg-chart-info/10 text-chart-info-ink"
									}
								>
									{isBlockMode ? "Block Mode" : "Mask & Restore"}
								</Badge>
								<Badge variant="secondary" className="font-mono">
									{backend}
								</Badge>
								<Badge
									variant="outline"
									className={
										failClosed
											? "border-border bg-muted text-foreground"
											: "border-chart-warning/30 bg-chart-warning/10 text-chart-warning-ink"
									}
								>
									<Lock className="size-3" />
									{failClosed ? "Fail Closed" : "Fail Open"}
								</Badge>
							</>
						) : (
							<Badge variant="outline" className="border-border bg-muted text-muted-foreground">
								<ShieldOff className="size-3" />
								Disabled
							</Badge>
						)}
					</div>
					<p className="text-muted-foreground text-sm">
						Pre-builtin prompt inspection and reversible placeholder masking before logging, caching, or provider dispatch.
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
					<AlertTitle>Unable to fetch PII status</AlertTitle>
					<AlertDescription>{error}</AlertDescription>
				</Alert>
			)}

			{!isEnabled ? (
				<Card>
					<CardHeader>
						<CardTitle className="flex items-center gap-2 text-base">
							<ShieldOff className="text-muted-foreground size-4" />
							O2 Router PII Guardrails Are Not Enabled
						</CardTitle>
						<CardDescription>
							Enable the built-in PII plugin in your local <code className="font-mono text-xs">o2router.yaml</code> configuration to
							detect and mask or block sensitive data before requests reach upstream models.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-4">
						<pre className="bg-muted/50 overflow-x-auto rounded-sm border p-4 font-mono text-xs leading-relaxed">
							{SAMPLE_PII_CONFIG}
						</pre>
						<p className="text-muted-foreground text-xs">
							Supported backends: <span className="font-mono">regex</span> (zero external dependencies) and{" "}
							<span className="font-mono">presidio</span> (self-hosted analyzer endpoints).
						</p>
					</CardContent>
				</Card>
			) : (
				<>
					<div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Requests Checked</CardDescription>
								<CardTitle className="font-mono text-2xl tabular-nums">{checkedTotal.toLocaleString()}</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs">
								Inspected in pre-builtin LLM hook
							</CardContent>
						</Card>

						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Entities Masked</CardDescription>
								<CardTitle className="font-mono text-2xl tabular-nums">{maskedTotal.toLocaleString()}</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs">
								Replaced with reversible placeholders
							</CardContent>
						</Card>

						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Requests Blocked</CardDescription>
								<CardTitle className="font-mono text-2xl tabular-nums">{blockedTotal.toLocaleString()}</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs">
								Short-circuited in block mode
							</CardContent>
						</Card>

						<Card className="gap-2 py-5">
							<CardHeader className="pb-0">
								<CardDescription>Analyzer Errors</CardDescription>
								<CardTitle
									className={`font-mono text-2xl tabular-nums ${errorsTotal > 0 ? "text-chart-error-ink" : ""}`}
								>
									{errorsTotal.toLocaleString()}
								</CardTitle>
							</CardHeader>
							<CardContent className="text-muted-foreground text-xs">
								{failClosed ? "Errors reject requests (fail closed)" : "Errors allow requests (fail open)"}
							</CardContent>
						</Card>
					</div>

					<Card>
						<CardHeader>
							<CardTitle className="text-base">Runtime Policy</CardTitle>
							<CardDescription>Active configuration reported by the O2 Router PII plugin.</CardDescription>
						</CardHeader>
						<CardContent className="space-y-4">
							<div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
								<div className="space-y-1">
									<div className="text-muted-foreground text-xs">Enforcement Mode</div>
									<div className="font-mono text-sm font-medium">{mode}</div>
								</div>
								<div className="space-y-1">
									<div className="text-muted-foreground text-xs">Analyzer Backend</div>
									<div className="font-mono text-sm font-medium">{backend}</div>
								</div>
								<div className="space-y-1">
									<div className="text-muted-foreground text-xs">Failure Handling</div>
									<div className="text-sm font-medium">
										{failClosed ? "Fail closed (503 on error)" : "Fail open (pass through)"}
									</div>
								</div>
								<div className="space-y-1">
									<div className="text-muted-foreground text-xs">Max Inspected Length</div>
									<div className="font-mono text-sm font-medium tabular-nums">
										{(pii?.max_chars ?? 0).toLocaleString()} chars
									</div>
								</div>
							</div>

							{pii?.entities && pii.entities.length > 0 && (
								<div className="space-y-2 border-t pt-4">
									<div className="text-muted-foreground text-xs">
										Monitored Entity Types ({pii.entities.length})
									</div>
									<div className="flex flex-wrap gap-1.5">
										{pii.entities.map((entity) => (
											<Badge key={entity} variant="secondary" className="font-mono text-xs">
												{entity}
											</Badge>
										))}
									</div>
								</div>
							)}
						</CardContent>
					</Card>

					<Card>
						<CardHeader>
							<CardTitle className="flex items-center gap-2 text-base">
								<ShieldAlert className="text-muted-foreground size-4" />
								Entity Detection Breakdown
							</CardTitle>
							<CardDescription>
								Secret-free counts of sensitive entity types masked since process startup. Raw values are never stored or logged.
							</CardDescription>
						</CardHeader>
						<CardContent>
							{entityRows.length === 0 ? (
								<p className="text-muted-foreground py-6 text-center text-sm">
									No entity types configured or detected yet.
								</p>
							) : (
								<div className="rounded-sm border">
									<Table>
										<TableHeader>
											<TableRow>
												<TableHead>Entity Type</TableHead>
												<TableHead>Status</TableHead>
												<TableHead className="text-right">Masked Count</TableHead>
												<TableHead className="w-56">Share</TableHead>
											</TableRow>
										</TableHeader>
										<TableBody>
											{entityRows.map((row) => {
												const pct = maskedTotal > 0 ? Math.min(100, (row.count / maskedTotal) * 100) : 0;
												return (
													<TableRow key={row.entity}>
														<TableCell className="font-mono text-xs font-medium">{row.entity}</TableCell>
														<TableCell>
															<Badge
																variant="outline"
																className={
																	row.configured
																		? "border-chart-success/30 bg-chart-success/10 text-chart-success-ink"
																		: "border-border bg-muted text-muted-foreground"
																}
															>
																{row.configured ? "Active" : "Observed"}
															</Badge>
														</TableCell>
														<TableCell className="text-right font-mono tabular-nums">
															{row.count.toLocaleString()}
														</TableCell>
														<TableCell>
															<div className="flex items-center gap-2">
																<div className="bg-muted h-1.5 flex-1 overflow-hidden rounded-full">
																	<div
																		className="bg-primary h-full rounded-full transition-all"
																		style={{ width: `${pct}%` }}
																	/>
																</div>
																<span className="text-muted-foreground w-11 text-right font-mono text-xs tabular-nums">
																	{pct.toFixed(0)}%
																</span>
															</div>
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
