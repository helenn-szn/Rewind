#define PAYLOAD 128
struct tried { __u32 from, to; __u16 from_port, port; __u8 protocol, kind; __u16 length; __u8 payload[PAYLOAD]; };
enum { SEEN, STOPPED, MISSED, SLOTS };
