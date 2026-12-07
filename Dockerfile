# Local/dev image: builds the UI and binary from source. Includes Maven + a JDK so the
# Maven generator works inside the container. (.NET SBOMs are best generated on the build agent.)
FROM node:24-alpine AS web
RUN corepack enable
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/server/dist ./internal/server/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/sbom-hub ./cmd/sbom-hub

FROM maven:3-eclipse-temurin-21
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && apt-get clean \
 && useradd --create-home --uid 10001 sbomhub \
 && install -d -o sbomhub -g sbomhub /home/sbomhub/data
COPY --from=anchore/syft:v1.57.2 /syft /usr/local/bin/syft
COPY --from=build /out/sbom-hub /usr/local/bin/sbom-hub
USER 10001
ENV HOME=/home/sbomhub
EXPOSE 8088
ENTRYPOINT ["sbom-hub"]
CMD ["serve", "--addr", "0.0.0.0:8088", "--data", "/home/sbomhub/data"]
