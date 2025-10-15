#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

struct headers {
    ethernet_t ethernet;
    ipv4_t     ipv4;
}

struct metadata_t { } // Vazio, mas necessário para a estrutura

parser MyParser(packet_in packet,
                out headers hdr,
                out metadata_t meta,
                out standard_metadata_t std_meta) {
    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x0800: parse_ipv4;
            default: accept;
        }
    }
    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

control MyIngress(inout headers hdr,
                  inout metadata_t meta,
                  inout standard_metadata_t std_meta) {

    // ==========================================================
    // AQUI ESTÁ A CORREÇÃO -> Trocamos port_t por bit<9>
    action send_to_port(bit<9> port) {
        std_meta.egress_spec = port;
    }
    // ==========================================================
    
    action drop() {
        mark_to_drop(std_meta);
    }

    // Tabela de encaminhamento baseada no DSCP
    table dscp_forward {
        key = {
            hdr.ipv4.diffserv: exact;
        }
        actions = {
            send_to_port;
            drop;
        }
        default_action = drop;
        size = 16;
    }
    
    // Tabela para encaminhar pacotes para os hosts finais
    table ipv4_forward {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            send_to_port;
            drop;
        }
        default_action = drop;
        size = 1024;
    }

    apply {
        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }
        
        // Verifica se o destino é h2 (10.0.2.1)
        if (hdr.ipv4.dstAddr == 0x0a000201) {
             // Se for para h2, a decisão é baseada no DSCP
            dscp_forward.apply();
        } else {
            // Se for para outro lugar (ex: a volta para h1), usa o encaminhamento normal
            ipv4_forward.apply();
        }
    }
}

// Blocos padrão
control MyEgress(inout headers hdr, inout metadata_t meta, inout standard_metadata_t std_meta) { apply { } }
control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
    }
}
control MyVerifier(inout headers hdr, inout metadata_t meta) { apply { } }
control MyComputeChecksum(inout headers hdr, inout metadata_t meta) { apply { } }

V1Switch( MyParser(), MyVerifier(), MyIngress(), MyEgress(), MyComputeChecksum(), MyDeparser() ) main;