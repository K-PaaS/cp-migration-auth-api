FROM golang:alpine AS builder

ENV GO111MODULE=on \
    CGO_ENABLED=0 \
    GOOS=linux \
    GOARCH=amd64

WORKDIR /build

COPY go.mod go.sum main.go ./

COPY api ./api
COPY docs ./docs
COPY model ./model
COPY action ./action
COPY config ./config

RUN go mod download

RUN go mod tidy

RUN go build -o main .

WORKDIR /dist

RUN cp /build/main .

FROM scratch

COPY --from=builder /dist/main .

COPY config.env .


ENV HMAC_KEY=${AUTH_HMAC_KEY} \
    PRIVATE_KEY=${AUTH_PRIVATE_KEY} \
    PUBLIC_KEY=${AUTH_PUBLIC_KEY} \
    KEYCLOAK_URI=${KEYCLOAK_URI} \
    KEYCLOAK_CP_CLIENT_ID=${KEYCLOAK_CP_CLIENT_ID} \
    KEYCLOAK_CP_CLIENT_SECRET=${KEYCLOAK_CP_CLIENT_SECRET} \
    KEYCLOAK_CP_REALM=${KEYCLOAK_CP_REALM}
    
ENTRYPOINT ["/main"]
