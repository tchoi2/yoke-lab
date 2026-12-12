module github.com/tchoi2/tawl/drivers/arp

go 1.27.4

require (
	connectrpc.com/connect v1.18.1
	github.com/scaleapi/agent-resource-plane/packages/sandboxd-client-go v0.0.0-20261212180914-0d937c9fc121
	github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go v0.0.0-20261212180914-0d937c9fc121
	github.com/tchoi2/tawl v0.0.0-00010101000000-000000000000
)

require (
	github.com/apapsch/go-jsonmerge/v2 v2.0.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/oapi-codegen/runtime v1.2.0 // indirect
	google.golang.org/protobuf v1.36.5 // indirect
)

replace github.com/tchoi2/tawl => ../..
