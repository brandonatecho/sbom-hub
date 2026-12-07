import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import type { Generator, Status } from "@/lib/api"

const GENERATOR_USE: Record<string, string> = {
  maven: "Generates SBOMs for Maven projects (pom.xml), including multi-module builds. Needs Maven and a JDK.",
  dotnet: "Generates SBOMs for .NET source: SDK-style projects and legacy packages.config. Needs the .NET SDK and dotnet-cyclonedx.",
  syft: "Scans deployed folders (IIS sites, publish output), archives and container images. Needs Syft.",
}

/** One status pill: hover for what it means and how to fix it, click to open the relevant guide. */
function Pill({
  label, ok, title, body, open, action = "Click to open the guide.",
}: { label: string; ok: boolean; title: string; body: string; open: () => void; action?: string }) {
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <button
            type="button"
            onClick={open}
            className="cursor-pointer rounded-full outline-none transition-opacity hover:opacity-80 focus-visible:ring-3 focus-visible:ring-ring/50"
          />
        }
      >
        <Badge variant={ok ? "secondary" : "outline"}>{label}</Badge>
      </TooltipTrigger>
      <TooltipContent className="max-w-sm text-left">
        <div className="grid gap-1">
          <p className="font-medium">{title}</p>
          <p>{body}</p>
          <p className="opacity-70">{action}</p>
        </div>
      </TooltipContent>
    </Tooltip>
  )
}

export function StatusBar({
  status, generators, onOpenDoc, onOpenSettings,
}: {
  status?: Status
  generators?: Generator[]
  onOpenDoc?: (slug: string, anchor?: string) => void
  onOpenSettings?: () => void
}) {
  const link = (text: string, slug: string, anchor?: string) => (
    <button className="underline underline-offset-4" onClick={() => onOpenDoc?.(slug, anchor)}>{text}</button>
  )
  return (
    <div className="grid gap-3">
      {status && !status.dtrackConfigured && (
        <Alert>
          <AlertTitle>Dependency-Track is not configured</AlertTitle>
          <AlertDescription>
            Enter the server URL and API key in <button className="underline underline-offset-4" onClick={() => onOpenSettings?.()}>Settings</button> (or set SBOMHUB_DTRACK_URL and SBOMHUB_DTRACK_API_KEY in the environment). Sources can be registered but runs will fail until then. {link("Open the setup guide", "dependency-track")}.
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
        {status && !status.dtrackConfigured && (
          <Pill
            label="Dependency-Track not set"
            ok={false}
            title="Dependency-Track is not configured"
            body="SBOM Hub uploads every SBOM to a Dependency-Track server. Enter its API URL and an API key in Settings (or set SBOMHUB_DTRACK_URL and SBOMHUB_DTRACK_API_KEY in the environment)."
            open={() => onOpenSettings?.()}
            action="Click to open Settings."
          />
        )}
        {status?.dtrackConfigured && status.dtrackReachable === false && (
          <Pill
            label="Dependency-Track unreachable"
            ok={false}
            title="Cannot reach Dependency-Track"
            body={`${status.dtrackError ?? "No answer from the server."} The URL must be the API server (port 8080 in the compose stack), reachable from where SBOM Hub runs.`}
            open={() => onOpenSettings?.()}
            action="Click to check the URL and key in Settings."
          />
        )}
        {status?.dtrackReachable && (
          <Pill
            label={`Dependency-Track ${status.dtrackVersion ?? ""}`.trim()}
            ok
            title="Connected to Dependency-Track"
            body={`Every SBOM is uploaded to ${status.dtrackUrl}, and the Inventory tab reads its projects, components and vulnerabilities from there.`}
            open={() => onOpenSettings?.()}
            action="Click to open Settings."
          />
        )}
        <Pill
          label={`Echo key ${status?.echoConfigured ? "set" : "not set"}`}
          ok={!!status?.echoConfigured}
          title={status?.echoConfigured ? "Echo platform key is set" : "No Echo platform key"}
          body={
            status?.echoConfigured
              ? "Used to fetch Echo image SBOMs and to look up which packages Echo vets or builds (the Echo column and coverage badges)."
              : "Without it, Echo image sources and Echo coverage do not work. Create a key in the Echo platform (Settings → Keys), then enter it in SBOM Hub's Settings (or set SBOMHUB_ECHO_KEY_NAME and SBOMHUB_ECHO_KEY)."
          }
          open={() => onOpenSettings?.()}
          action="Click to open Settings."
        />
        <Pill
          label={`Echo routing ${status?.echoRoutingConfigured ? "ready" : "not set"}`}
          ok={!!status?.echoRoutingConfigured}
          title={status?.echoRoutingConfigured ? "Echo routing is ready" : "Echo routing is not set up"}
          body={
            status?.echoRoutingConfigured
              ? "The Echo Libraries key is set, so Prefer Echo can build Maven and .NET projects against Echo's patched libraries."
              : "Needed for Prefer Echo to build against Echo's libraries. Create a Libraries key in the Echo platform (Settings → Keys) and enter its et-N name and key in SBOM Hub's Settings (or set SBOMHUB_ECHO_LIBRARIES_KEY_NAME and SBOMHUB_ECHO_LIBRARIES_KEY)."
          }
          open={() => onOpenSettings?.()}
          action="Click to open Settings."
        />
        <Pill
          label={`GitHub token ${status?.githubTokenConfigured ? "set" : "not set"}`}
          ok={!!status?.githubTokenConfigured}
          title={status?.githubTokenConfigured ? "GitHub token is set" : "No GitHub token"}
          body={
            status?.githubTokenConfigured
              ? "github sources can read each repository's dependency-graph SBOM from GitHub."
              : "github sources will fail without it. Add a token in Settings (or set SBOMHUB_GITHUB_TOKEN; for GitHub Enterprise Server also the API URL). Other source types are unaffected."
          }
          open={() => onOpenSettings?.()}
          action="Click to open Settings."
        />
        {generators?.map((g) => (
          <Pill
            key={g.name}
            label={`${g.name}: ${g.available ? "ready" : `${g.tool} missing`}`}
            ok={g.available}
            title={g.available ? `${g.name} generator is ready` : `${g.name} generator is not available`}
            body={`${GENERATOR_USE[g.name] ?? "Generates SBOMs."} ${
              g.available ? `\`${g.tool}\` was found on the PATH.` : `\`${g.tool}\` was not found on the PATH of this process. Install it, then restart SBOM Hub.`
            }`}
            open={() => onOpenDoc?.("install", "2-the-generators")}
          />
        ))}
      </div>
    </div>
  )
}
