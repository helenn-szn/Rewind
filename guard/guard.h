#define PAYLOAD 128
struct tried { __u32 from, to; __u16 from_port, port; __u8 protocol, kind; /* kind: STOP or PEER */ __u16 length; __u8 payload[PAYLOAD]; };
enum { STOP, PEER };
#define PEERS 16
enum { SEEN, STOPPED, MISSED, SLOTS };
