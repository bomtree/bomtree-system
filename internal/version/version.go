package version

// Version is the build-time version string for bomtree and bomtreed.
// Release builds inject the git tag via:
//
//	-ldflags "-X github.com/bomtree/bomtree-system/internal/version.Version=vX.Y.Z"
var Version = "dev"
