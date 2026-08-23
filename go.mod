module github.com/jianlu8023/go-ntls

go 1.22

replace (
	github.com/emmansun/gmsm => github.com/emmansun/gmsm v0.29.8
	github.com/golang/protobuf => github.com/golang/protobuf v1.4.2
)

require (
	github.com/emmansun/gmsm v0.29.8
	github.com/golang/protobuf v1.4.2
	golang.org/x/crypto v0.33.0
	golang.org/x/net v0.21.0
	google.golang.org/grpc v1.31.0
)

require (
	golang.org/x/sys v0.30.0 // indirect
	golang.org/x/text v0.22.0 // indirect
	google.golang.org/genproto v0.0.0-20190819201941-24fa4b261c55 // indirect
	google.golang.org/protobuf v1.23.0 // indirect
)
