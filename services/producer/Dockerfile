FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/producer .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 appuser
USER appuser
WORKDIR /app
COPY --from=builder /out/producer /app/producer

EXPOSE 8080
ENTRYPOINT ["/app/producer"]
