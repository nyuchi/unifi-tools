//! The evaluation file's ten questions, answered through the tools against the
//! fake UniFi. If the fixture or a tool changes, this fails before the XML lies.

mod common;

use common::*;
use serde_json::{Value, json};

fn answers() -> Vec<String> {
    let xml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/eval/unifi-mcp-eval.xml")).unwrap();
    xml.split("<answer>")
        .skip(1)
        .map(|s| s.split("</answer>").next().unwrap().to_string())
        .collect()
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        other => other.to_string(),
    }
}

#[tokio::test]
async fn the_ten_evaluation_answers_hold() {
    let want = answers();
    assert_eq!(want.len(), 10);
    let xml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/eval/unifi-mcp-eval.xml")).unwrap();
    assert_eq!(xml.matches("<question>").count(), 10);

    let h = start(Opts::default()).await;
    let c = as_user(&h, READER).await;
    // Every tool used here is read-only.
    let tools = c.list_all_tools().await.unwrap();
    let ro = |n: &str| {
        serde_json::to_value(tools.iter().find(|t| t.name == n).unwrap()).unwrap()["annotations"]["readOnlyHint"]
            == json!(true)
    };
    for n in [
        "unifi_list_hosts",
        "unifi_list_sites",
        "unifi_list_devices",
        "unifi_list_clients",
        "unifi_list_networks",
        "unifi_list_firewall_policies",
        "unifi_list_dhcp",
        "unifi_api_status",
    ] {
        assert!(ro(n), "{n}");
    }

    let hosts = call(&c, "unifi_list_hosts", json!({})).await.structured;
    let home = hosts["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "Home")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let office = hosts["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "Office")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let sites = call(&c, "unifi_list_sites", json!({})).await.structured;
    let site_id = |host: &str, name: &str| -> String {
        // The console's own site names come from its connector; the cloud list carries them as meta.desc.
        sites["sites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["host_id"] == host && x["desc"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let t = |h: &str, si: &str| json!({"host_id": h, "site_id": si});

    let mut got: Vec<String> = vec![];
    got.push(s(&hosts["count"]));
    got.push(s(&sites["count"]));
    let devices = call(&c, "unifi_list_devices", json!({})).await.structured;
    let offline_host = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["state"] == "offline")
        .unwrap()["host_id"]
        .clone();
    got.push(
        hosts["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == offline_host)
            .unwrap()["name"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    got.push(
        devices["devices"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["state"] == "online")
            .count()
            .to_string(),
    );
    let cl = call(&c, "unifi_list_clients", t(&home, &site_id(&home, "Default")))
        .await
        .structured;
    got.push(s(&cl["clients"][0]["vlan"]));
    let net = call(&c, "unifi_list_networks", t(&office, &site_id(&office, "HQ")))
        .await
        .structured;
    got.push(
        net["wlans"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|w| w["is_guest"] == true)
            .count()
            .to_string(),
    );
    let net = call(&c, "unifi_list_networks", t(&home, &site_id(&home, "Default")))
        .await
        .structured;
    got.push(s(&net["port_forwards"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "A1 web")
        .unwrap()["forward_to"]));
    let pol = call(&c, "unifi_list_firewall_policies", {
        let mut a = t(&home, &site_id(&home, "Default"));
        a["bindings_only"] = json!(true);
        a
    })
    .await
    .structured;
    got.push(s(&pol["total"]));
    let d = call(&c, "unifi_list_dhcp", t(&office, &site_id(&office, "Annex")))
        .await
        .structured;
    got.push(s(&d["fixed_ips"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"].as_str().unwrap().ends_with("printer"))
        .unwrap()["fixed_ip"]));
    let d = call(&c, "unifi_list_dhcp", t(&office, &site_id(&office, "HQ")))
        .await
        .structured;
    got.push(s(&d["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["network"] == "B1_Workloads")
        .unwrap()["range_start"]));

    assert_eq!(got, want);
    assert!(h.mock.writes().is_empty());
}
