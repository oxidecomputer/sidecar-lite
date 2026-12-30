use crate::main_pipeline;
use crate::test::sentinel_route_v4;
use p4_test::dynamic_softnpu::{build_jump_key, Interface4, JumpMatch, RxFrame, SoftNpu};
use p4_test::{dynamic_expect_frames as expect_frames, muffin_man};
use std::net::Ipv4Addr;

mod user_program_10 {
    p4_macro::use_p4!(p4 = "p4/user_program_10.p4", pipeline_name = "user_program_10");
}

const ET: u16 = 0x0800;

/// Source MAC that program 10's `set_src_mac` rule writes for 10.0.10.7.
const MODIFY_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];

///
///   Only flows with a user rule jump to program 10. Everything else is handled
///   by sidecar-lite as normal (route -> resolve). All packets go to 9.9.10.9,
///   routed out port 10 by test.rs's `sentinel_route_v4`.
///
///   src 10.0.10.5 -> no jump (no rule for it)  -> routed            -> phy10, src MAC unchanged
///   src 10.0.10.6 -> jump -> `drop` rule        -> dropped on return
///   src 10.0.10.7 -> jump -> `set_src_mac` rule -> routed on return -> phy10 with MODIFY_MAC
///
///                 *~~~~~~~~~~~~~~~~~*  jump (.6, .7 only)  *~~~~~~~~~~~~~~~~~~~~~*
///                 ~ sidecar-lite.p4 ~ -------------------> ~ user_program_10.p4  ~
///                 ~    (system)     ~ <------------------- ~    (program 10)     ~
///                 *~~~~~~~~~~~~~~~~~* return + drop flag   *~~~~~~~~~~~~~~~~~~~~~*
///                    ^           |
///                 rx |           | tx (routed: .5 directly, .7 after return)
///                    |           v
///               *=======*   *========*
///               | phy 1 |   | phy 10 |
///               *=======*   *========*
///

#[test]
fn user_prog_10() -> Result<(), anyhow::Error> {
    // sidecar-lite: route out port 10 (test.rs helper; no mac_rewrite, so src MAC is kept)
    let mut pipeline = main_pipeline::new(11);
    let dst: Ipv4Addr = sentinel_route_v4(&mut pipeline, 10).parse()?;

    let mut npu = SoftNpu::new(11, pipeline, false);
    npu.load_user_program(10, user_program_10::main_pipeline::new(11));

    let phy1 = npu.phy(1);
    let phy10 = npu.phy(10); // egress port for traffic returned from user_program_10

    npu.run();

    let no_rule_ip = Ipv4Addr::new(10, 0, 10, 5); // no user rule, so no jump entry
    let drop_ip    = Ipv4Addr::new(10, 0, 10, 6);
    let modify_ip  = Ipv4Addr::new(10, 0, 10, 7);

    // sidecar-lite: only flows that have a user rule jump to program 10
    for addr in [drop_ip, modify_ip] {        
        npu.add_table_entry(
            "ingress.dispatch.program_jump",
            "set_user_program_id",
            &build_jump_key(&JumpMatch { src_ipv4: Some(addr), ..Default::default() }),
            &10u16.to_le_bytes(),
        );
    }

    // user program 10 rules (LPM key: address + prefix length)
    npu.add_user_program_table_entry(
        10,
        "ingress.tbl",
        "drop",
        &[10, 0, 10, 6, 32],
        &[],
    );

    let mut mac = MODIFY_MAC;
    mac.reverse(); // params are stored LE

    npu.add_user_program_table_entry(
        10,
        "ingress.tbl",
        "set_src_mac",
        &[10, 0, 10, 7, 32],
        &mac,
    );

    let msg          = muffin_man!();
    let no_rule      = Interface4::new(phy1.clone(), no_rule_ip);
    let drop_pkt     = Interface4::new(phy1.clone(), drop_ip);
    let modify_pkt   = Interface4::new(phy1.clone(), modify_ip);

    // Not hitting the user program: .5 has no jump entry, routed to phy10 unchanged
    let sent0 = no_rule.send_ipv4(phy10.mac, dst, msg.0)?;
    expect_frames!(phy10, &[RxFrame::new(phy1.mac, ET, &sent0[20..])]);

    // Hitting the user program, drop: if msg.1 leaked it would reach
    // phy10 before sent2 and fail the MAC/payload check
    let _dropped = drop_pkt.send_ipv4(phy10.mac, dst, msg.1)?;
    let sent2 = modify_pkt.send_ipv4(phy10.mac, dst, msg.2)?;
    expect_frames!(phy10, &[RxFrame::new(MODIFY_MAC, ET, &sent2[20..])]);

    // Mixed: each packet takes its own path through the switch
    let sent3 = modify_pkt.send_ipv4(phy10.mac, dst, msg.3)?;             // jump    -> modify -> phy10
    expect_frames!(phy10, &[RxFrame::new(MODIFY_MAC, ET, &sent3[20..])]);
    let sent4 = no_rule.send_ipv4(phy10.mac, dst, msg.4)?;               // no jump -> phy10
    expect_frames!(phy10, &[RxFrame::new(phy1.mac, ET, &sent4[20..])]);
    let sent5 = modify_pkt.send_ipv4(phy10.mac, dst, msg.5)?;            // jump    -> modify -> phy10
    expect_frames!(phy10, &[RxFrame::new(MODIFY_MAC, ET, &sent5[20..])]);
    let sent6 = no_rule.send_ipv4(phy10.mac, dst, msg.6)?;               // no jump -> phy10
    expect_frames!(phy10, &[RxFrame::new(phy1.mac, ET, &sent6[20..])]);

    // Traffic counts
    assert_eq!(phy1.tx_count(), 7usize); // sent0 -> sent6
    assert_eq!(phy1.rx_count(), 0usize);

    assert_eq!(phy10.tx_count(), 0usize);
    assert_eq!(phy10.rx_count(), 6usize); // all but (msg.1 dropped)
    Ok(())
}
