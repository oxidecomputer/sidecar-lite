use crate::main_pipeline;
use crate::test::{assert_nat_encap, pipeline_init, sentinel_route_v4};
use p4_test::dynamic_softnpu::{
    build_jump_key, ternary_ipv4_field, ternary_mac_field, ternary_port_field,
    ternary_u8_field, v4_key, Interface4, JumpMatch, RxFrame, SoftNpu};
use p4_test::{dynamic_expect_frames as expect_frames, muffin_man};
use std::net::Ipv4Addr;

mod user_program_10 {
    p4_macro::use_p4!(p4 = "p4/user_program_10.p4", pipeline_name = "user_program_10");
}

mod user_program_60 {
    p4_macro::use_p4!(p4 = "p4/user_program_60.p4", pipeline_name = "user_program_60");
}

const ET: u16 = 0x0800;
const UDP: u8 = 17;
/// Source MAC that program 10's `set_src_mac` rule writes for 10.0.10.7.
const MODIFY_MAC_10: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
/// Source MAC that program 60's `set_src_mac` rule writes for 10.0.60.21.
const MODIFY_MAC_60: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x60];

///
///   Only flows with a user rule jump to program 10. Everything else is handled
///   by sidecar-lite as normal (route -> resolve). All packets go to 9.9.10.9,
///   routed out port 10 by test.rs's `sentinel_route_v4`.
///
///   src 10.0.10.5 -> no jump (no rule for it)  -> routed            -> phy10, src MAC unchanged
///   src 10.0.10.6 -> jump -> `drop` rule        -> dropped on return
///   src 10.0.10.7 -> jump -> `set_src_mac` rule -> routed on return -> phy10 with MODIFY_MAC_10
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

    let phy1  = npu.phy(1);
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

    let mut mac = MODIFY_MAC_10;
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
    expect_frames!(phy10, &[RxFrame::new(MODIFY_MAC_10, ET, &sent2[20..])]);

    // Mixed: each packet takes its own path through sidecar-lite
    let sent3 = modify_pkt.send_ipv4(phy10.mac, dst, msg.3)?;             // jump    -> modify -> phy10
    expect_frames!(phy10, &[RxFrame::new(MODIFY_MAC_10, ET, &sent3[20..])]);
    let sent4 = no_rule.send_ipv4(phy10.mac, dst, msg.4)?;               // no jump -> phy10
    expect_frames!(phy10, &[RxFrame::new(phy1.mac, ET, &sent4[20..])]);
    let sent5 = modify_pkt.send_ipv4(phy10.mac, dst, msg.5)?;            // jump    -> modify -> phy10
    expect_frames!(phy10, &[RxFrame::new(MODIFY_MAC_10, ET, &sent5[20..])]);
    let sent6 = no_rule.send_ipv4(phy10.mac, dst, msg.6)?;               // no jump -> phy10
    expect_frames!(phy10, &[RxFrame::new(phy1.mac, ET, &sent6[20..])]);

    // Traffic counts
    assert_eq!(phy1.tx_count(), 7usize); // sent0 -> sent6
    assert_eq!(phy1.rx_count(), 0usize);

    assert_eq!(phy10.tx_count(), 0usize);
    assert_eq!(phy10.rx_count(), 6usize); // all but (msg.1 dropped)
    Ok(())
}

// Key for user_program_60's 'tbl'; unspecified fields are wildcards.
// Field order must match the table key in user_program_60.p4.
#[derive(Default)]
struct RuleMatch {
    src_mac:    Option<[u8; 6]>,
    dst_mac:    Option<[u8; 6]>,
    src_ipv4:   Option<Ipv4Addr>,
    dst_ipv4:   Option<Ipv4Addr>,
    protocol:   Option<u8>,
    udp_src:    Option<u16>,
    udp_dst:    Option<u16>,
}

fn build_rule_key(m: &RuleMatch) -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&ternary_mac_field(m.src_mac));   // SRC_MAC
    key.extend_from_slice(&ternary_mac_field(m.dst_mac));   // DST_MAC
    key.extend_from_slice(&ternary_ipv4_field(m.src_ipv4)); // SRC_IPV4
    key.extend_from_slice(&ternary_ipv4_field(m.dst_ipv4)); // DST_IPV4
    key.extend_from_slice(&ternary_u8_field(m.protocol));   // PROTOCOL
    key.extend_from_slice(&ternary_port_field(m.udp_src));  // UDP_SRC_PORT
    key.extend_from_slice(&ternary_port_field(m.udp_dst));  // UDP_DST_PORT
    key
}

///
///   Part 1, program_jump matching: every way traffic can be sent to a user program.
///   All traffic goes to 9.9.60.0/24, routed out port 60 by test.rs's `sentinel_route_v4`.
///   Diverted traffic goes sidecar-lite -> program 60 -> sidecar-lite -> routed -> phy60.
///   Program 60 has no rules for these flows, so they return unchanged.
///
///   IP + port   src or dst 9.9.60.1  AND  src or dst port 6001
///   IP only     src 9.9.60.3, or dst 9.9.60.2, any/no ports
///   port only   src or dst port 6002, any IPs
///   partial     IP matches but not port, or port but not IP -> no jump -> phy60, src MAC unchanged
///               (canary: program 60 rewrites the src MAC for 9.9.60.51, so a wrong jump fails)
///
///   Part 2, program 60 rules (keys on eth/ipv4/udp fields):
///
///   dst .20 + protocol UDP          -> drop          -> sidecar-lite drops it
///   dst .20, not UDP                -> no rule       -> phy60, unchanged
///   dst .21 + udp dst 6021          -> set_src_mac   -> phy60 with MODIFY_MAC_60
///   dst .21, other port             -> no rule       -> phy60, unchanged
///   src/dst MAC + dst .22           -> set_dst_ip    -> 10.0.1.5 has no route -> sidecar-lite drops it
///
///                 *~~~~~~~~~~~~~~~~~*  jump (program_jump)  *~~~~~~~~~~~~~~~~~~~~~*
///                 ~ sidecar-lite.p4 ~ --------------------> ~ user_program_60.p4  ~
///                 ~    (system)     ~ <-------------------- ~    (program 60)     ~
///                 *~~~~~~~~~~~~~~~~~*  return + drop flag   *~~~~~~~~~~~~~~~~~~~~~*
///                    ^           |
///                 rx |           | tx (routed)
///                    |           v
///               *=======*   *========*
///               | phy 1 |   | phy 60 |
///               *=======*   *========*
///

#[test]
fn user_prog_60() -> Result<(), anyhow::Error> {
    // sidecar-lite: route 9.9.60.0/24 out port 60 (test.rs helper; no mac_rewrite, so src MAC is kept)
    let mut pipeline = main_pipeline::new(61);
    sentinel_route_v4(&mut pipeline, 60);

    let mut npu = SoftNpu::new(61, pipeline, false);
    npu.load_user_program(60, user_program_60::main_pipeline::new(61));

    let phy1  = npu.phy(1);
    let phy60 = npu.phy(60);

    npu.run();

    let target_ip   = Ipv4Addr::new(9, 9, 60, 1);  // IP + port
    let dst_only_ip = Ipv4Addr::new(9, 9, 60, 2);  // IP only (dst)
    let src_only_ip = Ipv4Addr::new(9, 9, 60, 3);  // IP only (src)
    let other_ip    = Ipv4Addr::new(9, 9, 60, 50); // matches nothing on its own
    let partial_ip  = Ipv4Addr::new(9, 9, 60, 51); // dst for partial matches (canary)
    let target_port: u16    = 6001;                // IP + port
    let port_only_port: u16 = 6002;                // port only
    let other_port: u16     = 6050;                // matches nothing

    let drop_ip     = Ipv4Addr::new(9, 9, 60, 20); // rule: drop UDP
    let modify_ip   = Ipv4Addr::new(9, 9, 60, 21); // rule: set_src_mac on port 6021
    let strand_ip   = Ipv4Addr::new(9, 9, 60, 22); // rule: set_dst_ip to an unrouted address
    let modify_port: u16 = 6021;
    let unrouted_ip = Ipv4Addr::new(60, 0, 1, 5);  // sidecar-lite has no route for this

    // ---- sidecar-lite: program_jump ----

    let mut jumps = Vec::new();

    // IP + port: src or dst IP, combined with src or dst port (4 entries)
    for (src_ipv4, dst_ipv4) in [(Some(target_ip), None), (None, Some(target_ip))] {
        for (udp_src, udp_dst) in [(Some(target_port), None), (None, Some(target_port))] {
            jumps.push(JumpMatch { src_ipv4, dst_ipv4, udp_src, udp_dst, ..Default::default() });
        }
    }
    
    // IP only: ports wildcarded, so non-UDP traffic matches too
    jumps.push(JumpMatch { src_ipv4: Some(src_only_ip), ..Default::default() });
    jumps.push(JumpMatch { dst_ipv4: Some(dst_only_ip), ..Default::default() });

    // Port only: IPs wildcarded
    jumps.push(JumpMatch { udp_src: Some(port_only_port), ..Default::default() });
    jumps.push(JumpMatch { udp_dst: Some(port_only_port), ..Default::default() });

    // Rule targets: send everything for .20/.21/.22 to program 60
    for addr in [drop_ip, modify_ip, strand_ip] {
        jumps.push(JumpMatch {dst_ipv4: Some(addr), ..Default::default() });
    }

    for m in &jumps {
        npu.add_table_entry(
            "ingress.dispatch.program_jump",
            "set_user_program_id",
            &build_jump_key(m),
            &60u16.to_le_bytes(),
        );
    }

    // ---- program 60 rules ----
    // Packets matching no rule continue unchanged (default NoAction).

    // drop: UDP to .20 only (protocol key); other protocols to .20 continue
    npu.add_user_program_table_entry(
        60,
        "ingress.tbl",
        "drop",
        &build_rule_key(&RuleMatch {
            dst_ipv4: Some(drop_ip),
            protocol: Some(UDP),
            ..Default::default()
        }),
        &[],
    );

    // modify: .21 on udp dst 6021 only (port key); rule supplies the new MAC
    let mut mac = MODIFY_MAC_60;
    mac.reverse(); // params are stored LE
    npu.add_user_program_table_entry(
        60,
        "ingress.tbl",
        "set_src_mac",
        &build_rule_key(&RuleMatch {
            dst_ipv4: Some(modify_ip),
            udp_dst: Some(modify_port),
            ..Default::default()
        }),
        &mac,
    );

    // canary: if a partial match wrongly jumps, its src MAC chnages and the check fails
    npu.add_user_program_table_entry(
        60,
        "ingress.tbl",
        "set_src_mac",
        &build_rule_key(&RuleMatch { dst_ipv4: Some(partial_ip), ..Default::default() }),
        &mac,
    );

    // modify into an effective drop: rewrite dst to an address the sidecar-lite
    // can't route (MAC keys)
    npu.add_user_program_table_entry(
        60,
        "ingress.tbl",
        "set_dst_ip",
        &build_rule_key(&RuleMatch {
            src_mac: Some(phy1.mac),
            dst_mac: Some(phy60.mac),
            dst_ipv4: Some(strand_ip),
            ..Default::default()
        }),
        &v4_key(unrouted_ip),
    );

    let msg        = muffin_man!();
    let pkt1       = Interface4::new(phy1.clone(), Ipv4Addr::new(60, 0, 0, 5));
    let target_src = Interface4::new(phy1.clone(), target_ip);
    let src_only   = Interface4::new(phy1.clone(), src_only_ip);
    let other_src  = Interface4::new(phy1.clone(), other_ip);

    // ---- Part 1: jump matching ----

    // IP + port
    let sent0 = target_src.send_udp(phy60.mac, other_ip, target_port, other_port, msg.0)?;
    let sent1 = target_src.send_udp(phy60.mac, other_ip, other_port, target_port, msg.1)?;
    let sent2 = other_src.send_udp(phy60.mac, target_ip, target_port, other_port, msg.2)?;
    let sent3 = other_src.send_udp(phy60.mac, target_ip, other_port, target_port, msg.3)?;
    
    // IP only (non-UDP)
    let sent4 = src_only.send_ipv4(phy60.mac, other_ip, msg.4)?;     // src IP only
    let sent5 = other_src.send_ipv4(phy60.mac, dst_only_ip, msg.5)?; // dst IP only

    // Port only
    let sent6 = pkt1.send_udp(phy60.mac, other_ip, port_only_port, other_port, msg.6)?;
    let sent7 = pkt1.send_udp(phy60.mac, other_ip, other_port, port_only_port, msg.7)?;

    expect_frames!(
        phy60,
        &[
            RxFrame::new(phy1.mac, ET, &sent0[28..]),
            RxFrame::new(phy1.mac, ET, &sent1[28..]),
            RxFrame::new(phy1.mac, ET, &sent2[28..]),
            RxFrame::new(phy1.mac, ET, &sent3[28..]),
            RxFrame::new(phy1.mac, ET, &sent4[20..]),
            RxFrame::new(phy1.mac, ET, &sent5[20..]),
            RxFrame::new(phy1.mac, ET, &sent6[28..]),
            RxFrame::new(phy1.mac, ET, &sent7[28..]),
        ]
    );

    // Partial matches: no jump, so the canary rule never runs and src MAC stays phy1.mac
    let sent8  = target_src.send_udp(phy60.mac, partial_ip, other_port, other_port, msg.8)?;
    let sent9  = other_src.send_udp(phy60.mac, partial_ip, target_port, other_port, msg.9)?;
    let sent10 = other_src.send_ipv4(phy60.mac, partial_ip, msg.10)?;

    expect_frames!(
        phy60,
        &[
            RxFrame::new(phy1.mac, ET, &sent8[28..]),
            RxFrame::new(phy1.mac, ET, &sent9[28..]),
            RxFrame::new(phy1.mac, ET, &sent10[20..]),
        ]
    );

    // ---- Part 2: program 60 rules ----
    // Dropped packets are sent before the canaries: if one leaked,
    // it would reach phy60 first and fail the payload check.

    let _dropped  = other_src.send_udp(phy60.mac, drop_ip, other_port, other_port, msg.11)?;
    let sent11    = other_src.send_ipv4(phy60.mac, drop_ip, msg.12)?;
    let _stranded = other_src.send_udp(phy60.mac, strand_ip, other_port, other_port, msg.13)?;
    let sent12    = other_src.send_udp(phy60.mac, modify_ip, other_port, other_port, msg.14)?;
    let sent13    = other_src.send_udp(phy60.mac, modify_ip, other_port, modify_port, msg.15)?;

    expect_frames!(
        phy60,
        &[
            RxFrame::new(phy1.mac,      ET, &sent11[20..]),
            RxFrame::new(phy1.mac,      ET, &sent12[28..]),
            RxFrame::new(MODIFY_MAC_60, ET, &sent13[28..]),
        ]
    );

    // Traffic counts
    assert_eq!(phy1.tx_count(), 16usize); // sent1 .. sent13, _dropped, _stranded
    assert_eq!(phy1.rx_count(), 0usize);

    assert_eq!(phy60.tx_count(), 0usize);
    assert_eq!(phy60.rx_count(), 14usize); // sent0 .. sent13 (_dropped, _stranded never arrive)

    Ok(())
}

/// Phase 1: NAT runs after the user program.
/// Packets to 1.2.3.4 (NAT address from test.rs 'vlan_routing_ingress') are
/// wrapped in geneve and sent to the sled on phy0.
/// 
/// 1st packet: no jump -> NAT -> phy0
/// 2nd packet: jump (user_program_10) -> return -> NAT -> phy0
/// 

#[test]
fn user_prog_nat_ingress() -> Result<(), anyhow::Error> {
    // sidecar-lite: NAT 1.2.3.4 -> sled (test.rs helper)
    let mut pipeline = main_pipeline::new(2);
    pipeline_init(&mut pipeline);

    let mut npu = SoftNpu::new(2, pipeline, false);
    npu.load_user_program(10, user_program_10::main_pipeline::new(2));

    let phy0 = npu.phy(0); // sled
    let phy1 = npu.phy(1); // outside

    npu.run();

    let nat_ip  = Ipv4Addr::new(1, 2, 3, 4);
    let msg     = muffin_man!();
    let outside = Interface4::new(phy1.clone(), Ipv4Addr::new(8, 8, 8, 8));

    // Baseline: no jump entry yet, normal NAT
    outside.send_udp(phy0.mac, nat_ip, 100, 1500, msg.0)?;
    let frames = phy0.recv();
    assert_eq!(frames.len(), 1);
    assert_nat_encap(&frames[0].payload, "fd00:1::1", 7777);

    // Now send traffic for 1.2.3.4 to program 10 first
    npu.add_table_entry(
        "ingress.dispatch.program_jump",
        "set_user_program_id",
        &build_jump_key(&JumpMatch { dst_ipv4: Some(nat_ip), ..Default::default() }),
        &10u16.to_le_bytes(),
    );

    // Jump -> no rule -> return -> NAT
    outside.send_udp(phy0.mac, nat_ip, 100, 1500, msg.1)?;
    let frames = phy0.recv();
    assert_eq!(frames.len(), 1);
    assert_nat_encap(&frames[0].payload, "fd00:1::1", 7777);

    // Traffic counts
    assert_eq!(phy1.tx_count(), 2usize);
    assert_eq!(phy1.tx_count(), 2usize);

    Ok(())
}