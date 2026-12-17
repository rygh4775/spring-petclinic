# 로컬 빌드 · 테스트 · 실행 기록

- 일자: 2026-12-10
- 브랜치 / 커밋: `rygh4775/aws-integration` @ `1a87d29`
- 환경: Amazon Linux 2023 (aarch64), 4 vCPU / 30 GB, Docker 25.0.14

## 1. 프로젝트 개요

| 항목 | 내용 |
| --- | --- |
| 프레임워크 | Spring Boot 4.2.0 (`spring-boot-starter-parent`), Java 17 |
| 웹 | Spring MVC + Thymeleaf, Bootstrap / Font Awesome (webjars) |
| 데이터 | Spring Data JPA, 기본 H2(인메모리), 프로파일 `mysql` / `postgres` |
| 기타 | Actuator(전체 엔드포인트 노출), Caffeine 캐시(JCache), i18n 메시지 번들 |
| 빌드 | Maven Wrapper(3.10.2)와 Gradle Wrapper 모두 제공. 이번에는 Maven 사용 |
| 빌드 시 검사 | enforcer(Java 17 이상), spring-javaformat validate, nohttp checkstyle, JaCoCo, CycloneDX SBOM |

패키지 구조 (`org.springframework.samples.petclinic`):

- `owner` — Owner / Pet / Visit 엔티티, 컨트롤러, 리포지토리, 검증기
- `vet` — Vet / Specialty, HTML 목록과 JSON(`/vets`) 제공
- `system` — 캐시·i18n 설정, 환영 페이지, 예외 데모용 `CrashController`(`/oups`)
- `model` — 공통 베이스 엔티티

DB 스키마와 초기 데이터는 `src/main/resources/db/{h2,hsqldb,mysql,postgres}`에 있으며
`database` 프로퍼티(기본값 `h2`)로 선택된다.

## 2. 사전 준비 (이 머신에 없어서 추가한 것)

머신에 JDK와 Docker Compose 플러그인이 없었다. 둘 다 sudo 없이 사용자 홈에 설치했다.

```bash
# JDK 17 (Amazon Corretto 17.0.21.1) — SHA-256이 일치할 때만 압축 해제
mkdir -p ~/.jdks/corretto-17 && cd ~/.jdks/corretto-17
JDK_URL=https://corretto.aws/downloads/latest/amazon-corretto-17-aarch64-linux-jdk.tar.gz
JDK_SHA_URL=https://corretto.aws/downloads/latest_sha256/amazon-corretto-17-aarch64-linux-jdk.tar.gz
curl -fsSL -o jdk.tar.gz "$JDK_URL" \
  && echo "$(curl -fsSL "$JDK_SHA_URL")  jdk.tar.gz" | sha256sum -c - \
  && tar xzf jdk.tar.gz --strip-components=1 && rm jdk.tar.gz

# Docker Compose 플러그인 v5.8.1 — SHA-256이 일치할 때만 설치
mkdir -p ~/.docker/cli-plugins /tmp/compose-dl && cd /tmp/compose-dl
COMPOSE_URL=https://github.com/docker/compose/releases/download/v5.8.1/docker-compose-linux-aarch64
curl -fsSL -O "$COMPOSE_URL" && curl -fsSL -O "$COMPOSE_URL.sha256" \
  && sha256sum -c docker-compose-linux-aarch64.sha256 \
  && install -m 755 docker-compose-linux-aarch64 ~/.docker/cli-plugins/docker-compose
```

`java`는 PATH에 등록하지 않았으므로 셸마다 아래를 먼저 실행한다.

```bash
export JAVA_HOME=~/.jdks/corretto-17 PATH=~/.jdks/corretto-17/bin:$PATH
```

## 3. 빌드와 테스트

```bash
./mvnw -B -ntp clean package
```

### 1차 시도 — 실패

- 결과: `Tests run: 83, Failures: 0, Errors: 2` → `BUILD FAILURE`
- 실패 테스트: `PostgresIntegrationTests.findAll`, `PostgresIntegrationTests.ownerDetails`
- 원인: 이 테스트는 Spring Boot의 Docker Compose 연동으로 `docker-compose.yml`의
  `postgres` 서비스를 띄우는데, 머신에 `docker compose` 명령이 없어
  ApplicationContext 로딩이 실패했다. 코드 문제가 아니라 환경 문제.
- 조치: 2절의 Docker Compose 플러그인 설치. 소스 변경 없음.

### 2차 시도 — 성공

- 결과: `Tests run: 83, Failures: 0, Errors: 0, Skipped: 0` → `BUILD SUCCESS` (1분 20초)
- 산출물: `target/spring-petclinic-4.0.0-SNAPSHOT.jar` (약 67 MB)
- javaformat / checkstyle(nohttp) 검사도 같은 빌드에서 통과

Docker가 필요한 테스트:

| 테스트 | 방식 | 이미지 |
| --- | --- | --- |
| `MySqlIntegrationTests` | Testcontainers | `mysql:26.10` |
| `PostgresIntegrationTests` | Docker Compose (`docker-compose.yml`) | `postgres:19.0` |

나머지 79개(컨트롤러 슬라이스, JPA 슬라이스, 검증기, i18n 동기화, H2 통합 테스트 등)는
Docker 없이 실행된다.

## 4. 로컬 실행과 동작 확인

```bash
java -jar target/spring-petclinic-4.0.0-SNAPSHOT.jar   # 기본 프로파일: H2 인메모리, 포트 8080
```

약 6.4초 만에 기동. `curl`로 확인한 내용:

| 확인 항목 | 결과 |
| --- | --- |
| `GET /actuator/health` | `{"status":"UP"}` |
| `GET /` | 200, "Welcome" |
| `GET /?lang=ko` | 200, "환영합니다" (i18n 동작) |
| `GET /owners/find`, `/owners?lastName=`, `/owners?lastName=Davis` | 200 |
| `GET /owners/1` | 200, 초기 데이터 "George Franklin" / 반려동물 "Leo" 표시 |
| `GET /owners/new`, `/owners/1/pets/new` | 200 |
| `GET /vets.html` | 200 |
| `GET /vets` | 200, JSON 수의사 목록 |
| 정적 리소스 (`/resources/css/petclinic.css`, Bootstrap webjar) | 200 |
| `POST /owners/new` (정상 값) | 302 → `/owners/11`, 이후 검색에서 조회됨 |
| `POST /owners/new` (잘못된 값) | 200, 폼 재표시(검증 오류) |
| `GET /oups` | 500 — 예외 데모용 엔드포인트로 의도된 동작 |
| `GET /nope` | 404 |

브라우저로 실제 화면을 렌더링해 본 것은 아니며, HTTP 응답 코드와 본문 내용으로 확인했다.

## 5. 참고

- 실행 로그: `/tmp/petclinic-build.log`(빌드), `/tmp/petclinic-run.log`(앱) — 임시 파일
- MySQL / PostgreSQL로 실행하려면 `docker compose up mysql` 또는 `postgres` 후
  `-Dspring.profiles.active=mysql` 또는 `postgres` 지정 (이번에는 실행하지 않음, 테스트로만 검증)
- Gradle 빌드(`./gradlew build`)는 이번에 실행하지 않았다.
