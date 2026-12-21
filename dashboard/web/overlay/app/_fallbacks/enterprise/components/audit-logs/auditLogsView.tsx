import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getApiBaseUrl } from "@/lib/utils/port";
import { AlertTriangle, ChevronDown, ChevronRight, Info, RefreshCw, ScrollText, User } from "lucide-react";
import { Fragment, useCallback, useEffect, useMemo, useState } from "react";

interface AuditEntry {
	id: number;
	// Each node numbers its own entries from 1 after every restart, so a row is
	// keyed by node, ID and time.
	node_id?: string;
	timestamp: string;
	actor_sub: string;
	actor_email?: string;
	method: string;
	path: string;
	status: number;
	event_name: string;
	target_type?: string;
	target_id?: string;
	target_name?: string;
	before?: unknown;
	after?: unknown;
}

interface AuditResponse {
	best_effort?: boolean;
	scope?: "local" | "cluster";
	total?: number;
	entries?: AuditEntry[];
}

function entryKey(entry: AuditEntry): string {
	return `${entry.node_id ?? ""}#${entry.id}#${entry.timestamp}`;
}

function hasSnapshot(value: unknown): boolean {
	return value !== undefined && value !== null;
}

function formatSnapshot(value: unknown): string {
	if (!hasSnapshot(value)) {
		return "";
	}
	if (typeof value === "string") {
		return value;
	}
	try {
		return JSON.stringify(value, null, 2);
	} catch {
		return String(value);
	}
}

function formatTimestamp(iso: string): string {
	const dt = new Date(iso);
	if (Number.isNaN(dt.getTime())) {
		return iso;
	}
	return dt.toLocaleString();
}

function methodBadgeClass(method: string): string {
	switch (method.toUpperCase()) {
		case "DELETE":
			return "border-chart-error/30 bg-chart-error/10 text-chart-error-ink";
		case "POST":
			return "border-chart-success/30 bg-chart-success/10 text-chart-success-ink";
		case "PUT":
		case "PATCH":
			return "border-chart-info/30 bg-chart-info/10 text-chart-info-ink";
		default:
			return "border-border bg-muted text-muted-foreground";
	}
}

function statusBadgeClass(status: number): string {
	if (status >= 500) {
		return "border-chart-error/30 bg-chart-error/10 text-chart-error-ink";
	}
	if (status >= 400) {
		return "border-chart-warning/30 bg-chart-warning/10 text-chart-warning-ink";
	}
	if (status >= 200 && status < 300) {
		return "border-chart-success/30 bg-chart-success/10 text-chart-success-ink";
	}
	return "border-border bg-muted text-muted-foreground";
}

export default function AuditLogsView() {
	const [entries, setEntries] = useState<AuditEntry[]>([]);
	const [total, setTotal] = useState(0);
	const [bestEffort, setBestEffort] = useState(true);
	const [clusterScope, setClusterScope] = useState(false);
	const [unavailable, setUnavailable] = useState(false);
	const [loading, setLoading] = useState(true);
	const [refreshing, setRefreshing] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
	const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

	const fetchAudit = useCallback(async (signal?: AbortSignal, isManual = false) => {
		if (isManual) {
			setRefreshing(true);
		}
		try {
			const res = await fetch(`${getApiBaseUrl()}/o2router/audit`, {
				credentials: "include",
				cache: "no-store",
				signal,
			});
			if (res.status === 404) {
				setUnavailable(true);
				setEntries([]);
				setTotal(0);
				setError(null);
				setLastUpdated(new Date());
				return;
			}
			if (!res.ok) {
				throw new Error(`Audit endpoint returned HTTP ${res.status}`);
			}
			const data = (await res.json()) as AuditResponse;
			setUnavailable(false);
			setBestEffort(data?.best_effort ?? true);
			setClusterScope(data?.scope === "cluster");
			setTotal(data?.total ?? 0);
			setEntries(Array.isArray(data?.entries) ? data.entries : []);
			setError(null);
			setLastUpdated(new Date());
		} catch (err) {
			if (err instanceof DOMException && err.name === "AbortError") {
				return;
			}
			setError(err instanceof Error ? err.message : "Failed to load admin audit logs.");
		} finally {
			setLoading(false);
			setRefreshing(false);
		}
	}, []);

	useEffect(() => {
		const controller = new AbortController();
		void fetchAudit(controller.signal);
		return () => controller.abort();
	}, [fetchAudit]);

	const expandableIds = useMemo(
		() => entries.filter((e) => hasSnapshot(e.before) || hasSnapshot(e.after)).map(entryKey),
		[entries],
	);

	const showNode = clusterScope || entries.some((e) => Boolean(e.node_id));
	const columnCount = showNode ? 7 : 6;

	const allExpanded = expandableIds.length > 0 && expandableIds.every((id) => Boolean(expandedIds[id]));

	const toggleRow = (id: string) => {
		setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
	};

	const toggleAll = () => {
		if (allExpanded) {
			setExpandedIds({});
			return;
		}
		const next: Record<string, boolean> = {};
		for (const id of expandableIds) {
			next[id] = true;
		}
		setExpandedIds(next);
	};

	return (
		<div className="h-full w-full overflow-y-auto p-4 md:p-6">
			<div className="mx-auto w-full max-w-7xl space-y-6">
				<div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
					<div className="space-y-1">
						<div className="flex flex-wrap items-center gap-2">
							<h1 className="text-xl font-semibold tracking-tight">Admin Audit Logs</h1>
							{bestEffort && !unavailable && (
								<Badge
									variant="outline"
									className="border-chart-warning/30 bg-chart-warning/10 text-chart-warning-ink"
								>
									{clusterScope ? "Cluster Feed (Best Effort)" : "In-Memory Ring (Best Effort)"}
								</Badge>
							)}
							{!loading && !unavailable && (
								<Badge variant="secondary" className="font-mono tabular-nums">
									{total > entries.length
										? `Showing ${entries.length} of ${total.toLocaleString()}`
										: `${total.toLocaleString()} recorded`}
								</Badge>
							)}
						</div>
						<p className="text-muted-foreground text-sm">
							Mutating admin API calls enriched with SSO actor identity and secret-free before/after config snapshots.
						</p>
					</div>

					<div className="flex items-center gap-2 self-start">
						{lastUpdated && (
							<span className="text-muted-foreground mr-1 text-xs tabular-nums">
								Updated {lastUpdated.toLocaleTimeString()}
							</span>
						)}
						{expandableIds.length > 0 && (
							<Button variant="outline" size="sm" onClick={toggleAll}>
								{allExpanded ? "Collapse Diffs" : "Expand Diffs"}
							</Button>
						)}
						<Button
							variant="outline"
							size="sm"
							onClick={() => void fetchAudit(undefined, true)}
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
						<AlertTitle>Unable to fetch audit logs</AlertTitle>
						<AlertDescription>{error}</AlertDescription>
					</Alert>
				)}

				{loading ? (
					<Card>
						<CardContent className="space-y-3 pt-6">
							{Array.from({ length: 5 }).map((_, idx) => (
								<Skeleton key={idx} className="h-10 w-full" />
							))}
						</CardContent>
					</Card>
				) : unavailable ? (
					<Alert variant="info">
						<Info className="size-4" />
						<AlertTitle>Audit log endpoint unavailable</AlertTitle>
						<AlertDescription>
							This gateway instance did not expose <code className="font-mono text-xs">/api/o2router/audit</code>. Verify the
							O2 Router gateway binary is running with the dashboard API enabled.
						</AlertDescription>
					</Alert>
				) : entries.length === 0 ? (
					<Card>
						<CardHeader>
							<CardTitle className="flex items-center gap-2 text-base">
								<ScrollText className="text-muted-foreground size-4" />
								No Admin Audit Events Yet
							</CardTitle>
							<CardDescription>
								Mutating dashboard requests appear here once the OIDC dashboard BFF is enabled and an admin updates gateway
								configuration.
							</CardDescription>
						</CardHeader>
						<CardContent className="text-muted-foreground space-y-2 text-xs">
							{clusterScope ? (
								<p>
									This feed lists the newest entries every gateway node shared on the cluster bus. Each node keeps Before and
									After snapshots for its own entries only. Every event is also emitted as a structured JSON log line
									(<code className="font-mono">admin audit event</code>) for external log shipping.
								</p>
							) : (
								<p>
									The UI buffer is a bounded in-memory ring reset on restart. Every event is also emitted as a structured JSON
									log line (<code className="font-mono">admin audit event</code>) for external log shipping.
								</p>
							)}
						</CardContent>
					</Card>
				) : (
					<Card>
						<CardHeader>
							<CardTitle className="text-base">Recent Admin Mutations</CardTitle>
							<CardDescription>
								Newest first. Expand any row with snapshots to inspect secret-free Before and After JSON payloads.
							</CardDescription>
						</CardHeader>
						<CardContent>
							<div className="rounded-sm border">
								<Table>
									<TableHeader>
										<TableRow>
											<TableHead className="w-10" />
											<TableHead>Time</TableHead>
											{showNode && <TableHead>Node</TableHead>}
											<TableHead>Actor</TableHead>
											<TableHead>Event</TableHead>
											<TableHead>Request</TableHead>
											<TableHead>Target</TableHead>
										</TableRow>
									</TableHeader>
									<TableBody>
										{entries.map((entry) => {
											const canExpand = hasSnapshot(entry.before) || hasSnapshot(entry.after);
											const key = entryKey(entry);
											const isExpanded = Boolean(expandedIds[key]);
											const actorPrimary = entry.actor_email || entry.actor_sub || "unknown";
											const actorSecondary =
												entry.actor_email && entry.actor_sub && entry.actor_email !== entry.actor_sub
													? entry.actor_sub
													: null;
											const targetLabel = entry.target_name || entry.target_id || "";

											return (
												<Fragment key={key}>
													<TableRow
														className={canExpand ? "cursor-pointer" : undefined}
														onClick={canExpand ? () => toggleRow(key) : undefined}
													>
														<TableCell className="w-10 pr-0">
															{canExpand ? (
																<button
																	type="button"
																	aria-expanded={isExpanded}
																	aria-label={isExpanded ? "Collapse change diff" : "Expand change diff"}
																	className="text-muted-foreground hover:text-foreground inline-flex size-6 items-center justify-center rounded-sm"
																	onClick={(ev) => {
																		ev.stopPropagation();
																		toggleRow(key);
																	}}
																>
																	{isExpanded ? (
																		<ChevronDown className="size-4" />
																	) : (
																		<ChevronRight className="size-4" />
																	)}
																</button>
															) : (
																<span className="inline-block size-6" />
															)}
														</TableCell>
														<TableCell className="font-mono text-xs tabular-nums" title={entry.timestamp}>
															{formatTimestamp(entry.timestamp)}
														</TableCell>
														{showNode && (
															<TableCell>
																<span className="max-w-32 truncate font-mono text-xs" title={entry.node_id}>
																	{entry.node_id || "-"}
																</span>
															</TableCell>
														)}
														<TableCell>
															<div className="flex items-center gap-1.5">
																<User className="text-muted-foreground size-3.5 shrink-0" />
																<div className="min-w-0">
																	<div className="truncate text-xs font-medium">{actorPrimary}</div>
																	{actorSecondary && (
																		<div className="text-muted-foreground truncate font-mono text-[11px]">
																			{actorSecondary}
																		</div>
																	)}
																</div>
															</div>
														</TableCell>
														<TableCell className="font-mono text-xs font-medium">
															{entry.event_name || `api.${entry.method}`}
														</TableCell>
														<TableCell>
															<div className="flex items-center gap-1.5">
																<Badge
																	variant="outline"
																	className={`font-mono text-[11px] ${methodBadgeClass(entry.method)}`}
																>
																	{entry.method}
																</Badge>
																<span
																	className="max-w-56 truncate font-mono text-xs"
																	title={entry.path}
																>
																	{entry.path}
																</span>
																<Badge
																	variant="outline"
																	className={`font-mono text-[11px] tabular-nums ${statusBadgeClass(entry.status)}`}
																>
																	{entry.status}
																</Badge>
															</div>
														</TableCell>
														<TableCell>
															{entry.target_type || targetLabel ? (
																<div className="flex items-center gap-1.5">
																	{entry.target_type && (
																		<Badge variant="secondary" className="font-mono text-[11px]">
																			{entry.target_type}
																		</Badge>
																	)}
																	{targetLabel && (
																		<span className="max-w-44 truncate font-mono text-xs" title={targetLabel}>
																			{targetLabel}
																		</span>
																	)}
																</div>
															) : (
																<span className="text-muted-foreground text-xs">-</span>
															)}
														</TableCell>
													</TableRow>

													{canExpand && isExpanded && (
														<TableRow className="bg-muted/20 hover:bg-muted/20">
															<TableCell colSpan={columnCount} className="whitespace-normal py-4">
																<div className="space-y-3">
																	<div className="text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs">
																		<span>Audit ID: #{entry.id}</span>
																		{entry.actor_sub && <span>Subject: {entry.actor_sub}</span>}
																		{entry.target_id && <span>Target ID: {entry.target_id}</span>}
																	</div>
																	<div className="grid gap-4 md:grid-cols-2">
																		<div className="space-y-1.5">
																			<div className="text-muted-foreground text-xs font-medium">Before</div>
																			{hasSnapshot(entry.before) ? (
																				<pre className="bg-card max-h-80 overflow-auto rounded-sm border p-3 font-mono text-xs leading-relaxed">
																					{formatSnapshot(entry.before)}
																				</pre>
																			) : (
																				<div className="bg-card text-muted-foreground rounded-sm border border-dashed p-3 text-xs">
																					None (new resource)
																				</div>
																			)}
																		</div>
																		<div className="space-y-1.5">
																			<div className="text-muted-foreground text-xs font-medium">After</div>
																			{hasSnapshot(entry.after) ? (
																				<pre className="bg-card max-h-80 overflow-auto rounded-sm border p-3 font-mono text-xs leading-relaxed">
																					{formatSnapshot(entry.after)}
																				</pre>
																			) : (
																				<div className="bg-card text-muted-foreground rounded-sm border border-dashed p-3 text-xs">
																					None (removed resource)
																				</div>
																			)}
																		</div>
																	</div>
																</div>
															</TableCell>
														</TableRow>
													)}
												</Fragment>
											);
										})}
									</TableBody>
								</Table>
							</div>
						</CardContent>
					</Card>
				)}
			</div>
		</div>
	);
}
