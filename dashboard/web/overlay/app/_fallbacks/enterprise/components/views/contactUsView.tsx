import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

interface Props {
	className?: string;
	icon: ReactNode;
	title: string;
	description?: string;
	readmeLink?: string;
	align?: "middle" | "top";
	testIdPrefix?: string;
}

export default function ContactUsView({ icon, title, className, align = "middle", testIdPrefix }: Props) {
	return (
		<div
			data-testid={testIdPrefix ? `${testIdPrefix}-o2router-local-view` : undefined}
			className={cn(
				"flex flex-col items-center gap-4 px-6 py-12 text-center",
				align === "middle" ? "justify-center" : "justify-start",
				className,
			)}
		>
			<div className="text-muted-foreground">{icon}</div>
			<div className="flex flex-col items-center gap-2">
				<Badge variant="outline" className="border-border bg-muted text-muted-foreground font-mono text-xs">
					O2 Router Gateway
				</Badge>
				<h1 className="text-foreground text-xl font-medium">{title}</h1>
				<p className="text-muted-foreground max-w-[540px] text-sm font-normal leading-relaxed">
					This view is not enabled in this O2 Router build. Configure gateway plugins, PII guardrails, and routing
					policies in <code className="font-mono text-xs">o2router.yaml</code>, and dashboard SSO under{" "}
					<code className="font-mono text-xs">auth:</code> in{" "}
					<code className="font-mono text-xs">o2router-ui.yaml</code>.
				</p>
			</div>
		</div>
	);
}
