"""Passes visitors through to Cowrie, which sits on a network with no way out.

Cowrie would normally see every visitor as "the relay". To keep the real
source address, we send one extra line first (the "PROXY protocol", version 1):

    PROXY TCP4 <visitor ip> <relay ip> <visitor port> <relay port>

Cowrie reads that line and logs the visitor's address. Anything a visitor
sends comes after it, so visitors can't fake the address.

The relay only ever connects to Cowrie. It never reads or logs the traffic.
"""
import asyncio

LISTEN_PORT = 2222
COWRIE = ("cowrie", 2222)
MAX_VISITORS = 50
CHUNK = 16384

visitors = 0


def proxy_header(source, destination):
    family = "TCP6" if ":" in source[0] else "TCP4"
    return f"PROXY {family} {source[0]} {destination[0]} {source[1]} {destination[1]}\r\n".encode("ascii")


async def copy(reader, writer):
    while data := await reader.read(CHUNK):
        writer.write(data)
        await writer.drain()


async def handle(visitor_in, visitor_out):
    global visitors
    if visitors >= MAX_VISITORS:
        visitor_out.close()
        return
    visitors += 1
    cowrie_out = None
    tasks = []
    try:
        cowrie_in, cowrie_out = await asyncio.wait_for(asyncio.open_connection(*COWRIE), timeout=5)
        cowrie_out.write(
            proxy_header(visitor_out.get_extra_info("peername"), visitor_out.get_extra_info("sockname"))
        )
        tasks = [
            asyncio.create_task(copy(visitor_in, cowrie_out)),
            asyncio.create_task(copy(cowrie_in, visitor_out)),
        ]
        # When either side hangs up, end the whole conversation.
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (OSError, asyncio.TimeoutError) as error:
        print(f"could not reach Cowrie: {error}", flush=True)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        visitor_out.close()
        if cowrie_out:
            cowrie_out.close()
        visitors -= 1


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", LISTEN_PORT)
    print(f"relay listening on {LISTEN_PORT}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
