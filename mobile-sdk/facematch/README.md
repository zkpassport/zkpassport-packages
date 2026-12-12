# Rust Facematch Lib

## Download Models

The tests read the models from `modules/facematch/ios/models/`. From the project root, run:

```sh
mkdir -p modules/facematch/ios/models
curl -o modules/facematch/ios/models/arcface.ort https://cdn.zkpassport.id/models/arcface.ort
curl -o modules/facematch/ios/models/scrfd_2.5g_bnkps.ort https://cdn.zkpassport.id/models/scrfd_2.5g_bnkps.ort
```

## Run Tests

From the folder `modules/facematch/rust`, run:

```sh
cargo test -- --show-output
```
