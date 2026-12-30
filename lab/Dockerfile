# CVE-2026-15409 lab: mock SMA1000 /wsproxy tunnel + a real Erlang/OTP 25
# distribution node (OTP 25 is the last release that accepts the legacy
# dist_flags value hard-coded in the PoC).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY mockws.go .
RUN CGO_ENABLED=0 go build -trimpath -o /mockws mockws.go

FROM erlang:25.3-slim
COPY --from=build /mockws /mockws
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
