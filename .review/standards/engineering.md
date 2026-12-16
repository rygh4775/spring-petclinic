# 엔지니어링 표준

1. Controller는 HTTP 요청 처리와 화면 선택만 맡고, 데이터 접근은 Spring Data repository를 통해서만 합니다.
2. 폼 바인딩은 `setAllowedFields` 또는 `setDisallowedFields`로 바인딩 가능한 필드를 명시합니다. `id`와 연관 엔티티는 요청 값으로 바인딩하지 않습니다.
3. 입력 검증은 Bean Validation 애너테이션이나 `Validator`로 하고, 같은 규칙이 템플릿과 SQL 스키마에서도 일관되어야 합니다.
4. 페이지 번호는 화면에서 1부터, Spring Data `Pageable`에서 0부터 시작합니다. 두 체계를 넘나드는 변환은 한 곳에서만 합니다.
5. 동작을 바꾸는 변경에는 그 동작을 검증하는 테스트를 함께 넣습니다. 테스트를 삭제하거나 `@Disabled`로 끄는 변경은 이유를 PR에 적습니다.
6. 화면에 보이는 문자열은 `messages*.properties`에 두고, 새 키는 모든 언어 파일에 추가합니다.
7. Maven과 Gradle 빌드는 같은 의존성과 버전을 선언해야 합니다. 한쪽만 바꾸지 않습니다.
