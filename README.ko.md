# Sysruna / memseal

한국어 네이티브, 메모리 저장 전 PII 게이트 및 이중 시간(Bi-Temporal) 계층형 기억 엔진(`:8796`)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/memseal?lang=ko)

## 핵심 기능
- 저장 전 PII 차단 및 프롬프트 오염(Poisoning) 거부(`422`)
- L1/L2/L3 3계층 메모리 및 교차 룸 리콜 ACL
- 운영 인스팅트 계층(`/v1/instincts/record`, `/list`) 및 `v0.2.2` 폐기 영수증

## 빠른 시작
```bash
git clone https://github.com/Sysruna/memseal.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
