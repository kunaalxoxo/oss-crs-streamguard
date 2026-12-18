group "default" {
  targets = ["streamguard-base"]
}

target "streamguard-base" {
  dockerfile = "oss-crs/streamguard.Dockerfile"
  context    = "."
  tags       = ["crs-streamguard:latest"]
}
