"""tidewell-signer: TW1-HMAC-SHA256 request signing for the Tidewell API v2."""
from . import _twsig
from .signer import Signer, SignatureError

__version__ = "2.4.1"
__all__ = ["Signer", "SignatureError", "native_tag", "__version__"]


def native_tag():
    """Wheel tag of the bundled native core (e.g. cp38-abi3-linux_x86_64)."""
    return _twsig.abi_tag()
