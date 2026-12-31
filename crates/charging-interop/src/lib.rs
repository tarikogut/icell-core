//! Explicit disposable PostgreSQL integration suite, not a network service.
#![forbid(unsafe_code)]
#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use diameter_cc::{
        adapter::{handle_async, TrustedContext},
        Answer, Request as Ccr, RequestType, Subscription, Unit as DUnit,
    };
    use http_body_util::{BodyExt, Full};
    use hyper::{client::conn::http2, header, Request, StatusCode};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use icell_charging::{Balance, Unit};
    use icell_charging_pg::PgEngine;
    use icell_chf_sbi::{
        ChargingDataRequest, ChargingDataResponse, MultipleUnitUsage, NfIdentification, Units,
        UsedUnit, CHARGING_DATA,
    };
    use tokio::net::{TcpListener, TcpStream};
    use tokio_postgres::NoTls;
    const ACCOUNT: &str = "imsi-001010000000005";
    async fn connect(dsn: &str) -> PgEngine {
        let (client, connection) = tokio_postgres::connect(dsn, NoTls).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        PgEngine::new(client, 16, 128)
    }
    async fn post(
        sender: &mut http2::SendRequest<Full<Bytes>>,
        uri: &str,
        req: &ChargingDataRequest,
    ) -> (StatusCode, Option<String>, Bytes) {
        let req = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(req.encode().unwrap())))
            .unwrap();
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), sender.send_request(req))
            .await
            .unwrap()
            .unwrap();
        let status = res.status();
        let loc = res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string());
        (
            status,
            loc,
            res.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    #[tokio::test]
    #[ignore = "requires an explicitly provisioned disposable PostgreSQL database"]
    async fn shared_database_chf_and_diameter_no_double_spend() {
        let dsn = std::env::var("ICELL_INTEROP_TEST_DSN")
            .expect("set only to a dedicated empty disposable test database");
        let parsed: tokio_postgres::Config = dsn.parse().unwrap();
        assert!(parsed
            .get_dbname()
            .is_some_and(|db| db.starts_with("icell_") && db.ends_with("_test")));
        assert!(!parsed.get_hosts().is_empty());
        assert!(parsed
            .get_hostaddrs()
            .iter()
            .all(std::net::IpAddr::is_loopback));
        assert!(parsed.get_hosts().iter().all(|h| match h {
            tokio_postgres::config::Host::Unix(p) => p.starts_with("/tmp/"),
            tokio_postgres::config::Host::Tcp(s) => s
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()),
        }));
        let mut dia = connect(&dsn).await;
        dia.migrate().await.unwrap();
        dia.provision(ACCOUNT, 100).await.unwrap();
        dia.tariff(10, Unit::Octets, 1).await.unwrap();
        let chf = connect(&dsn).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(icell_chf_sbi::serve(listener, chf));
        let (mut sender, conn) = http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(TcpStream::connect(addr).await.unwrap()),
        )
        .await
        .unwrap();
        let client = tokio::spawn(conn);
        let mut create = ChargingDataRequest {
            subscriber_identifier: ACCOUNT.into(),
            nf_consumer_identification: NfIdentification {
                node_functionality: "SMF".into(),
                nf_name: "00000000-0000-4000-8000-000000000005".into(),
            },
            invocation_timestamp: "2026-12-31T00:00:00Z".into(),
            invocation_sequence_number: 1,
            charging_id: 777,
            multiple_unit_usage: vec![MultipleUnitUsage {
                rating_group: 10,
                requested_unit: Some(Units {
                    total_volume: Some(60),
                    ..Units::default()
                }),
                used_unit_container: vec![],
            }],
            retransmission_indicator: false,
        };
        let uri = format!("http://{addr}{CHARGING_DATA}");
        let (status, location, body) = post(&mut sender, &uri, &create).await;
        assert_eq!(status, StatusCode::CREATED);
        let location = location.unwrap();
        assert_eq!(
            serde_json::from_slice::<ChargingDataResponse>(&body)
                .unwrap()
                .multiple_unit_information[0]
                .granted_unit
                .total_volume,
            Some(60)
        );
        let duplicate = post(&mut sender, &uri, &create).await;
        assert_eq!(duplicate.0, StatusCode::CREATED);
        assert_eq!(duplicate.1.as_deref(), Some(location.as_str()));
        let ctx = TrustedContext {
            origin_host: "pgw.invalid",
            origin_realm: "lab.invalid",
            destination_realm: "ocs.invalid",
            service_context: "lab@icell.invalid",
            subscription_kind: 1,
            subscription_data: "001010000000005",
            account: ACCOUNT,
            rating_group: 10,
        };
        let mut ccr = Ccr {
            hop_by_hop: 1,
            end_to_end: 2,
            retransmitted: false,
            session_id: "pgw.invalid;interop;1".into(),
            origin_host: ctx.origin_host.into(),
            origin_realm: ctx.origin_realm.into(),
            destination_realm: ctx.destination_realm.into(),
            service_context: ctx.service_context.into(),
            request_type: RequestType::Initial,
            number: 0,
            subscription: Subscription {
                kind: 1,
                data: ctx.subscription_data.into(),
            },
            rating_group: 10,
            requested: Some(DUnit::Octets(60)),
            used: None,
        };
        let ans = Answer::decode(
            &handle_async(
                &mut dia,
                &ccr.encode().unwrap(),
                &ctx,
                "ocs.invalid",
                "ocs.invalid",
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ans.granted, Some(DUnit::Octets(40)));
        assert_eq!(
            dia.balance(ACCOUNT).await.unwrap(),
            Some(Balance {
                available: 0,
                reserved: 100,
                debited: 0
            })
        );
        create.invocation_sequence_number = 2;
        create.multiple_unit_usage[0].requested_unit = None;
        create.multiple_unit_usage[0].used_unit_container = vec![UsedUnit {
            local_sequence_number: 1,
            total_volume: Some(20),
            time: None,
            service_specific_units: None,
        }];
        let release = format!("{location}/release");
        assert_eq!(
            post(&mut sender, &release, &create).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            post(&mut sender, &release, &create).await.0,
            StatusCode::NO_CONTENT
        );
        ccr.request_type = RequestType::Termination;
        ccr.number = 1;
        ccr.requested = None;
        ccr.used = Some(DUnit::Octets(10));
        let reply = handle_async(
            &mut dia,
            &ccr.encode().unwrap(),
            &ctx,
            "ocs.invalid",
            "ocs.invalid",
        )
        .await
        .unwrap();
        assert_eq!(Answer::decode(&reply).unwrap().result_code, 2001);
        assert_eq!(
            dia.balance(ACCOUNT).await.unwrap(),
            Some(Balance {
                available: 70,
                reserved: 0,
                debited: 30
            })
        );
        drop(dia);
        let mut reopened = connect(&dsn).await;
        ccr.retransmitted = true;
        assert_eq!(
            Answer::decode(
                &handle_async(
                    &mut reopened,
                    &ccr.encode().unwrap(),
                    &ctx,
                    "ocs.invalid",
                    "ocs.invalid"
                )
                .await
                .unwrap()
            )
            .unwrap()
            .result_code,
            2001
        );
        assert_eq!(
            reopened.balance(ACCOUNT).await.unwrap(),
            Some(Balance {
                available: 70,
                reserved: 0,
                debited: 30
            })
        );
        server.abort();
        client.abort();
    }
}
