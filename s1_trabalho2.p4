#include <core.p4>
#include <v1model.p4>

// Definição dos cabeçalhos que vamos processar
header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv; // Este é o campo DSCP que vamos marcar!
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

header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> length;
    bit<16> checksum;
}

// Estrutura dos cabeçalhos no pacote
struct headers {
    ethernet_t ethernet;
    ipv4_t     ipv4;
    udp_t      udp;
}

struct metadata_t {
    bit<2> meter_color; // Armazena a cor retornada pelo medidor (Green ou Red)
}

// ========== PARSER ==========
// O parser identifica e extrai os cabeçalhos do pacote.
parser MyParser(packet_in packet, out headers hdr) {
    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x0800: parse_ipv4; // Se for IPv4, vai para o próximo estado
            default: accept;    // Se não, aceita e para o processamento
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            17: parse_udp; // Se for UDP, continua
            default: accept; // Se não, aceita e para o processamento (será dropado no Ingress)
        }
    }

    state parse_udp {
        packet.extract(hdr.udp);
        transition accept;
    }
}

// ========== INGRESS PIPELINE ==========
// Aqui acontece toda a lógica de medição e marcação.
control MyIngress(inout headers hdr,
                  inout metadata_t meta,
                  inout standard_metadata_t std_meta) {

    // Definição do medidor (Meter)
    meter<bit<3>>(meter_t) flow_meter;

    // Instanciação do medidor
    // Mede em bytes por segundo.
    // 1.000.000 bytes/s = 8 Mb/s (o limiar)
    // flow_meter_inst será definido externamente na configuração do switch/control plane.
    meter<bit<3>>(MeterType.BYTES) flow_meter_inst;

    // Chave para identificar o fluxo (5-tupla)
    key_t flow_key = {
        hdr.ipv4.srcAddr,
        hdr.ipv4.dstAddr,
        hdr.udp.srcPort,
        hdr.udp.dstPort,
        hdr.ipv4.protocol
    };

    // Ação para marcar pacotes como ALTA PRIORIDADE (Green)
    action mark_dscp_green() {
        // AF41 = 34
        hdr.ipv4.diffserv = 34;
    }

    // Ação para marcar pacotes como BAIXA PRIORIDADE (Red)
    action mark_dscp_red() {
        // Best Effort (BE) = 0
        hdr.ipv4.diffserv = 0;
    }
    
    // Ação para encaminhar o pacote para S2
    action forward(port_t port) {
        std_meta.egress_spec = port;
    }
    
    // Ação para dropar o pacote
    action drop() {
        std_meta.egress_spec = 511; // Porta de descarte
    }

    // Tabela para encaminhar pacotes para S2
    table ipv4_forward {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            forward;
            drop;
        }
        default_action = drop;
        size = 1024;
    }

    // Lógica Principal do Ingress
    apply {
        // Passo 1: Verifica se o pacote é UDP. Se não for, dropa.
        if (!hdr.ipv4.isValid() || !hdr.udp.isValid()) {
            drop();
            return;
        }

        // Passo 2: Executa o medidor para o fluxo atual
        // O resultado (cor) é salvo em `meta.meter_color`
        flow_meter_inst.execute(flow_key, meta.meter_color);

        // Passo 3: Marca o DSCP com base na cor retornada pelo medidor
        if (meta.meter_color == Color.GREEN) {
            mark_dscp_green();
        } else { // Color.RED
            mark_dscp_red();
        }

        // Passo 4: Encaminha o pacote para o próximo switch (S2)
        ipv4_forward.apply();
    }
}

// ========== EGRESS, DEPARSER, ETC. ==========
// Estas partes são padrão e não precisam de modificação para este trabalho.

control MyEgress(inout headers hdr, inout metadata meta, inout standard_metadata_t std_meta) {
    apply { }
}

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.udp);
    }
}

control MyVerifier(inout headers hdr, inout metadata meta) {
    apply {
        // O checksum do IPv4 precisa ser recalculado porque modificamos o campo DSCP.
        verify_checksum(true, hdr, hdr.ipv4.hdrChecksum, ChecksumAlgorithm.csum16);
    }
}

V1Switch(
    MyParser(),
    MyVerifier(),
    MyIngress(),
    MyEgress(),
    MyDeparser()
) main;