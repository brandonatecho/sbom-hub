import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import type { Generator, Status } from "@/lib/api"

export function StatusBar({
  status, generators, onOpenDoc,
}: { status?: Status; generators?: Generator[]; onOpenDoc?: (slug: string, anchor?: string) => void }) {
  const link = (text: string, slug: string, anchor?: string) => (
    <button className="underline underline-offset-4" onClick={() => onOpenDoc?.(slug, anchor)}>{text}</button>
  )
  return (
    <div className="grid gap-3">
      {status && !status.dtrackConfigured && (
        <Alert>
          <AlertTitle>Dependency-Track is not configured</AlertTitle>
          <AlertDescription>
            Set SBOMHUB_DTRACK_URL and SBOMHUB_DTRACK_API_KEY and restart. Sources can be registered but runs will fail until then. {link("Open the setup guide", "dependency-track")}.
          </AlertDescription>
        </Alert>
      )}
      {status?.vulnData?.checked && (!status.vulnData.nuget || !status.vulnData.maven) && (
        <Alert>
          <AlertTitle>
            Vulnerability data is missing for {[!status.vulnData.nuget && ".NET (NuGet)", !status.vulnData.maven && "Java (Maven)"].filter(Boolean).join(" and ")}
          </AlertTitle>
          <AlertDescription>
            Dependency-Track shows “0 vulnerabilities” for these packages because it has no advisories for them, which does not
            mean they are clean. Enable the OSV data source (Administration → Vulnerability Sources → OSV) or run
            scripts/dt-enable-osv.sh. {link("Open the guide", "dependency-track", "2-vulnerability-data-for-net-and-java")}.
          </AlertDescription>
        </Alert>
      )}
      {status?.dtrackConfigured && status.dtrackReachable === false && (
        <Alert variant="destructive">
          <AlertTitle>Cannot reach Dependency-Track</AlertTitle>
          <AlertDescription>{status.dtrackError}</AlertDescription>
        </Alert>
      )}
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        {status?.dtrackReachable && <Badge variant="secondary">Dependency-Track {status.dtrackVersion}</Badge>}
        <Badge variant={status?.echoConfigured ? "secondary" : "outline"}>Echo key {status?.echoConfigured ? "set" : "not set"}</Badge>
        <Badge variant={status?.echoRoutingConfigured ? "secondary" : "outline"} title="Libraries key, used to route builds through Echo">Echo routing {status?.echoRoutingConfigured ? "ready" : "not set"}</Badge>
        <Badge variant={status?.githubTokenConfigured ? "secondary" : "outline"}>GitHub token {status?.githubTokenConfigured ? "set" : "not set"}</Badge>
        {generators?.map((g) => (
          <Badge key={g.name} variant={g.available ? "secondary" : "outline"} title={`needs ${g.tool} on PATH`}>
            {g.name}: {g.available ? "ready" : `${g.tool} missing`}
          </Badge>
        ))}
      </div>
    </div>
  )
}
