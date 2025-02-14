import socket
import sys

def test_dns(hostname):
    print(f"Testing resolution for: {hostname}")
    try:
        addr = socket.gethostbyname(hostname)
        print(f"SUCCESS: {hostname} resolved to {addr}")
    except Exception as e:
        print(f"FAILED: {hostname} could not be resolved. Error: {e}")

if __name__ == "__main__":
    test_dns("zap")
    test_dns("ollama")
    test_dns("redis")
    test_dns("testphp.vulnweb.com")
    test_dns("google.com")
