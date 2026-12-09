FROM node:24-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json ./
RUN npm install --no-package-lock
COPY web/ ./
RUN npm run build

FROM golang:1.24-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -o /out/promptshield ./cmd/promptshield

FROM alpine:3.21
WORKDIR /app
COPY --from=go-builder /out/promptshield /app/promptshield
COPY --from=web-builder /src/web/dist /app/web/dist
ENV PORT=8080
ENV PROMPTSHIELD_STATIC_DIR=/app/web/dist
EXPOSE 8080
ENTRYPOINT ["/app/promptshield"]
