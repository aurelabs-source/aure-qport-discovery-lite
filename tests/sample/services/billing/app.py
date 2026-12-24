# QPort Discovery 스모크 테스트용 예시 코드
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec

key = ec.generate_private_key(ec.SECP256R1())
digest = hashlib.sha1(b"data").hexdigest()
# 다음 단계: ML-KEM-768 하이브리드로 전환 예정
