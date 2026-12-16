(module
  (func (export "sentra_policy_v1")
    (param $secrets i32) (param $vulnerabilities i32)
    (param $misconfigurations i32) (param $highest_risk i32)
    (result i32)
    local.get $secrets
    i32.eqz))
