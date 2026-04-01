from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from pathlib import Path

def generate_keys():
    print("🔐 Generating RSA Key Pairs (2048-bit)...\n")
    
    # Create keys directory
    keys_dir = Path("keys")
    keys_dir.mkdir(exist_ok=True)
    
    # ===== Django Keys =====
    print("📝 Generating Django keys...")
    django_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Save Django private key
    with open(keys_dir / "django_private.pem", "wb") as f:
        f.write(django_private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Save Django public key
    django_public = django_private.public_key()
    with open(keys_dir / "django_public.pem", "wb") as f:
        f.write(django_public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    
    # ===== Agent Keys =====
    print("📝 Generating Agent keys...")
    agent_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Save Agent private key
    with open(keys_dir / "agent_private.pem", "wb") as f:
        f.write(agent_private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Save Agent public key
    agent_public = agent_private.public_key()
    with open(keys_dir / "agent_public.pem", "wb") as f:
        f.write(agent_public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    
    print("\n✅ Key generation complete!\n")


if __name__ == "__main__":
    generate_keys()