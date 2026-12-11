# 往期漏洞扫描脚本 + 知识库联合索引（自动生成）

生成时间：2026-11-11；脚本库：emergency-vuls-rules\python；知识库：emergency_vul_data.xls

用法：新 CVE 拿到影响软件后先查本表——**知识库已有条目**说明版本矩阵有先例；
**已有脚本**说明提取逻辑有先例，打开样例脚本复制 detect_* / version_from_*_root / is_*_root，只改版本条件。
（软件名经过归一化匹配；找不到时试厂商名/产品名片段）

| 软件 | 知识库条目 | 版本比对类 | POC类 | 已有脚本CVE数 | 平台 | 检测渠道 | 版本锚点 | 样例脚本 |
|---|---|---|---|---|---|---|---|---|
| 1Panel | 2 | 2 | 0 | 0 | - | - | - | - |
| <=20.0.0-alpha.2 | 1 | 1 | 0 | 0 | - | - | - | - |
| aaa-artifacts | 1 | 1 | 0 | 0 | - | - | - | - |
| aakka-http-core_2.13.0-m3 | 1 | 1 | 0 | 0 | - | - | - | - |
| absint-a3 | 1 | 1 | 0 | 0 | - | - | - | - |
| absint-astree | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Accumulo | 1 | 1 | 0 | 0 | - | - | - | - |
| accumulo-shell | 1 | 1 | 0 | 0 | - | - | - | - |
| accurev | 1 | 1 | 0 | 0 | - | - | - | - |
| acegi-security | 1 | 1 | 0 | 0 | - | - | - | - |
| acs-aem-commons | 3 | 3 | 0 | 0 | - | - | - | - |
| active-directory | 9 | 9 | 0 | 0 | - | - | - | - |
| activemq | 11 | 10 | 1 | 3 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2026-34197/linux/vuls.py |
| activemq-all | 7 | 7 | 0 | 0 | - | - | - | - |
| ActiveMQ Artemis | 1 | 1 | 0 | 0 | - | - | - | - |
| activemq-broker | 3 | 3 | 0 | 0 | - | - | - | - |
| activemq-client | 12 | 12 | 0 | 0 | - | - | - | - |
| activemq-core | 3 | 3 | 0 | 0 | - | - | - | - |
| activemq-openwire-generator | 1 | 1 | 0 | 0 | - | - | - | - |
| activemq-parent | 5 | 5 | 0 | 0 | - | - | - | - |
| activemq-web-console | 3 | 3 | 0 | 0 | - | - | - | - |
| activemq-web-demo | 1 | 1 | 0 | 0 | - | - | - | - |
| Adminer | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2021-21311/linux/vuls.py |
| Adobe ColdFusion | 29 | 29 | 0 | 18 | linux/windows | jar_maps_fd |  | python/CVE-2010-2861/linux/vuls.py |
| aerospike-client | 1 | 1 | 0 | 0 | - | - | - | - |
| agent-server-parameter | 2 | 2 | 0 | 0 | - | - | - | - |
| aircompressor | 2 | 2 | 0 | 0 | - | - | - | - |
| Apache Airflow | 10 | 10 | 0 | 0 | - | - | - | - |
| Apache Airflow Webserver | 1 | 1 | 0 | 0 | - | - | - | - |
| akka-actor | 1 | 1 | 0 | 0 | - | - | - | - |
| akka-actor_2.11 | 1 | 1 | 0 | 0 | - | - | - | - |
| akka-cluster-metrics_2.13 | 1 | 1 | 0 | 0 | - | - | - | - |
| akka-http-core | 2 | 2 | 0 | 0 | - | - | - | - |
| akka-http-core_2.11 | 2 | 2 | 0 | 0 | - | - | - | - |
| akka-management_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| akka-stream-kafka_2.11 | 1 | 1 | 0 | 0 | - | - | - | - |
| alauda-devops-pipeline | 2 | 2 | 0 | 0 | - | - | - | - |
| alauda-kubernetes-support | 2 | 2 | 0 | 0 | - | - | - | - |
| allure-commandline | 1 | 1 | 0 | 0 | - | - | - | - |
| allure-generator | 2 | 2 | 0 | 0 | - | - | - | - |
| alluxio-core-common | 1 | 1 | 0 | 0 | - | - | - | - |
| alluxio-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| alphab | 1 | 1 | 0 | 0 | - | - | - | - |
| alpine | 2 | 2 | 0 | 0 | - | - | - | - |
| altcha | 1 | 1 | 0 | 0 | - | - | - | - |
| amazon-s3-encryption-client-java | 1 | 1 | 0 | 0 | - | - | - | - |
| ambari | 8 | 8 | 0 | 0 | - | - | - | - |
| ambari-contrib-views | 1 | 1 | 0 | 0 | - | - | - | - |
| am-distribution-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| amf-serializer | 1 | 1 | 0 | 0 | - | - | - | - |
| am-parent | 3 | 3 | 0 | 0 | - | - | - | - |
| amqp-client | 2 | 2 | 0 | 0 | - | - | - | - |
| analysis-core | 4 | 4 | 0 | 0 | - | - | - | - |
| anchorchain | 1 | 1 | 0 | 0 | - | - | - | - |
| anchore-container-scanner | 3 | 3 | 0 | 0 | - | - | - | - |
| android-gif-drawable | 2 | 2 | 0 | 0 | - | - | - | - |
| android-lint | 2 | 2 | 0 | 0 | - | - | - | - |
| android-signing | 1 | 1 | 0 | 0 | - | - | - | - |
| androidsvg | 1 | 1 | 0 | 0 | - | - | - | - |
| angular | 1 | 1 | 0 | 0 | - | - | - | - |
| ansible | 4 | 4 | 0 | 0 | - | - | - | - |
| ansible-tower | 3 | 3 | 0 | 0 | - | - | - | - |
| ant | 4 | 4 | 0 | 0 | - | - | - | - |
| antisamy | 7 | 7 | 0 | 0 | - | - | - | - |
| ant-media-server | 3 | 3 | 0 | 0 | - | - | - | - |
| Anythingllm | 8 | 8 | 0 | 8 | linux/windows | docker, registry_uninstall |  | python/CVE-2026-24477/linux/vuls.py |
| Apache | 16 | 16 | 0 | 0 | - | - | - | - |
| apache-any23 | 4 | 4 | 0 | 0 | - | - | - | - |
| apache-artemis | 1 | 1 | 0 | 0 | - | - | - | - |
| apache-atlas | 5 | 5 | 0 | 0 | - | - | - | - |
| apache-cassandra | 1 | 1 | 0 | 0 | - | - | - | - |
| apache-cxf | 8 | 8 | 0 | 0 | - | - | - | - |
| apache-dubbo | 1 | 1 | 0 | 0 | - | - | - | - |
| apachejmeter | 3 | 3 | 0 | 0 | - | - | - | - |
| apache-karaf | 7 | 7 | 0 | 0 | - | - | - | - |
| apache-ldap-api | 1 | 1 | 0 | 0 | - | - | - | - |
| apache-mime4j-core | 1 | 1 | 0 | 0 | - | - | - | - |
| apache-mime4j-storage | 1 | 1 | 0 | 0 | - | - | - | - |
| apache-qpid-broker-j | 3 | 3 | 0 | 0 | - | - | - | - |
| apache-shiro | 1 | 1 | 0 | 0 | - | - | - | - |
| apache-submarine | 1 | 1 | 0 | 0 | - | - | - | - |
| apache-tomee | 1 | 1 | 0 | 0 | - | - | - | - |
| api | 2 | 2 | 0 | 0 | - | - | - | - |
| apicaloadtest | 2 | 2 | 0 | 0 | - | - | - | - |
| api-ldap-model | 1 | 1 | 0 | 0 | - | - | - | - |
| apiman-manager-api-rest-impl | 2 | 2 | 0 | 0 | - | - | - | - |
| Apache Apisix | 4 | 4 | 0 | 0 | - | - | - | - |
| apktool-lib | 1 | 1 | 0 | 0 | - | - | - | - |
| apm-agent-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| apm-webapp | 1 | 1 | 0 | 0 | - | - | - | - |
| apoc | 4 | 4 | 0 | 0 | - | - | - | - |
| apoc-core | 1 | 1 | 0 | 0 | - | - | - | - |
| apollo | 4 | 4 | 0 | 0 | - | - | - | - |
| apollo-core | 1 | 1 | 0 | 0 | - | - | - | - |
| apollo-project | 1 | 1 | 0 | 0 | - | - | - | - |
| app-detector | 1 | 1 | 0 | 0 | - | - | - | - |
| appdynamics-dashboard | 1 | 1 | 0 | 0 | - | - | - | - |
| applatix | 1 | 1 | 0 | 0 | - | - | - | - |
| application | 1 | 1 | 0 | 0 | - | - | - | - |
| application-admintools | 1 | 1 | 0 | 0 | - | - | - | - |
| application-blog-ui | 2 | 2 | 0 | 0 | - | - | - | - |
| application-changerequest-default | 1 | 1 | 0 | 0 | - | - | - | - |
| application-changerequest-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| application-ckeditor-ui | 2 | 2 | 0 | 0 | - | - | - | - |
| application-confluence-migrator-pro-ui | 2 | 2 | 0 | 0 | - | - | - | - |
| application-director-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| application-licensing-licensor-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| applitools-eyes | 3 | 3 | 0 | 0 | - | - | - | - |
| apprenda | 1 | 1 | 0 | 0 | - | - | - | - |
| aqua-microscanner | 2 | 2 | 0 | 0 | - | - | - | - |
| aqua-security-scanner | 3 | 3 | 0 | 0 | - | - | - | - |
| aqua-serverless | 1 | 1 | 0 | 0 | - | - | - | - |
| arcadedb-server | 1 | 1 | 0 | 0 | - | - | - | - |
| archiva | 11 | 11 | 0 | 0 | - | - | - | - |
| archiva-common | 3 | 3 | 0 | 0 | - | - | - | - |
| Archive_Tar | 1 | 1 | 0 | 1 | linux/windows |  | composer.lock | python/CVE-2020-28949/linux/vuls.py |
| armeria | 3 | 3 | 0 | 0 | - | - | - | - |
| armeria-saml | 1 | 1 | 0 | 0 | - | - | - | - |
| armeria-xds | 1 | 1 | 0 | 0 | - | - | - | - |
| arrow-ank-gradle | 1 | 1 | 0 | 0 | - | - | - | - |
| arrp | 1 | 1 | 0 | 0 | - | - | - | - |
| artemis-commons | 1 | 1 | 0 | 0 | - | - | - | - |
| artemis-core-client | 2 | 2 | 0 | 0 | - | - | - | - |
| artemis-java-test-sandbox | 3 | 3 | 0 | 0 | - | - | - | - |
| artemis-native | 1 | 1 | 0 | 0 | - | - | - | - |
| artemis-openwire-protocol | 2 | 2 | 0 | 0 | - | - | - | - |
| artemis-pom | 1 | 1 | 0 | 0 | - | - | - | - |
| artemis-project | 1 | 1 | 0 | 0 | - | - | - | - |
| artemis-server | 3 | 3 | 0 | 0 | - | - | - | - |
| artifactory | 10 | 10 | 0 | 0 | - | - | - | - |
| artifact-repository-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| asakusa-satellite-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| assembla | 1 | 1 | 0 | 0 | - | - | - | - |
| assembla-auth | 3 | 3 | 0 | 0 | - | - | - | - |
| assembla-merge-request-builder | 1 | 1 | 0 | 0 | - | - | - | - |
| assertj-core | 1 | 1 | 0 | 0 | - | - | - | - |
| asset-pipeline | 2 | 2 | 0 | 0 | - | - | - | - |
| associated-files-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| astrbot | 1 | 1 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2025-48957/linux/vuls.py |
| async-http-client | 6 | 6 | 0 | 0 | - | - | - | - |
| athenz | 1 | 1 | 0 | 0 | - | - | - | - |
| atlas-common | 7 | 7 | 0 | 0 | - | - | - | - |
| Atlassian | 1 | 1 | 0 | 0 | - | - | - | - |
| Atlassian Bitbucket | 1 | 1 | 0 | 0 | - | - | - | - |
| atlassian-bitbucket-server-integration | 3 | 3 | 0 | 0 | - | - | - | - |
| Atlassian Confluence | 12 | 12 | 0 | 0 | - | - | - | - |
| atlassian-connect-spring-boot | 1 | 1 | 0 | 0 | - | - | - | - |
| atlassian-connect-spring-boot-starter | 1 | 1 | 0 | 0 | - | - | - | - |
| atlassian crowd | 2 | 1 | 1 | 0 | - | - | - | - |
| Atlassian Crowd Remote Code Execution | 0 | 0 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2019-11580/linux/vuls.py |
| Atlassian Jira | 3 | 3 | 0 | 0 | - | - | - | - |
| Atlassian Jira Importers Plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| atomix | 7 | 7 | 0 | 0 | - | - | - | - |
| audit2db | 3 | 3 | 0 | 0 | - | - | - | - |
| audit-trail | 3 | 3 | 0 | 0 | - | - | - | - |
| authentication-portal | 1 | 1 | 0 | 0 | - | - | - | - |
| authentikat-jwt_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| authorize-project | 1 | 1 | 0 | 0 | - | - | - | - |
| autocomplete-parameter | 3 | 3 | 0 | 0 | - | - | - | - |
| autonomiq | 2 | 2 | 0 | 0 | - | - | - | - |
| avatar | 1 | 1 | 0 | 0 | - | - | - | - |
| avatica-core | 1 | 1 | 0 | 0 | - | - | - | - |
| aviator | 1 | 1 | 0 | 0 | - | - | - | - |
| avro | 3 | 3 | 0 | 0 | - | - | - | - |
| avro-compiler | 1 | 1 | 0 | 0 | - | - | - | - |
| avs | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-android-sdk-mobile-client | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-beanstalk-publisher-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-cloudwatch-logs-publisher | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-codebuild | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-codecommit-trigger | 5 | 5 | 0 | 0 | - | - | - | - |
| aws-codepipeline | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-credentials | 3 | 3 | 0 | 0 | - | - | - | - |
| aws-device-farm | 1 | 1 | 0 | 0 | - | - | - | - |
| awseb-deployment-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-encryption-sdk-java | 2 | 2 | 0 | 0 | - | - | - | - |
| aws-global-configuration | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-iot-device-sdk | 4 | 4 | 0 | 0 | - | - | - | - |
| aws-java-sdk-s3 | 1 | 1 | 0 | 0 | - | - | - | - |
| aws-sam | 1 | 1 | 0 | 0 | - | - | - | - |
| axis | 7 | 7 | 0 | 0 | - | - | - | - |
| axis2 | 5 | 5 | 0 | 0 | - | - | - | - |
| axmlrpc | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-acs | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-ad | 6 | 6 | 0 | 0 | - | - | - | - |
| azure-cli | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-core-amqp | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-credentials | 3 | 3 | 0 | 0 | - | - | - | - |
| azure-event-grid-notifier | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-identity | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-keyvault | 2 | 2 | 0 | 0 | - | - | - | - |
| azure-publishersettings-credentials | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-security-keyvault-keys | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-storage-blob | 1 | 1 | 0 | 0 | - | - | - | - |
| azure-vm-agents | 6 | 6 | 0 | 0 | - | - | - | - |
| backlog | 1 | 1 | 0 | 0 | - | - | - | - |
| badge | 2 | 2 | 0 | 0 | - | - | - | - |
| ballcat-codegen | 1 | 1 | 0 | 0 | - | - | - | - |
| BaoTa | 1 | 1 | 0 | 0 | - | - | - | - |
| bart | 1 | 1 | 0 | 0 | - | - | - | - |
| base | 2 | 2 | 0 | 0 | - | - | - | - |
| basyx.sdk | 2 | 2 | 0 | 0 | - | - | - | - |
| batch-task | 1 | 1 | 0 | 0 | - | - | - | - |
| batik-script | 9 | 9 | 0 | 0 | - | - | - | - |
| batik-bridge | 1 | 1 | 0 | 0 | - | - | - | - |
| batik-codec-fix | 2 | 2 | 0 | 0 | - | - | - | - |
| batik-svgbrowser | 1 | 1 | 0 | 0 | - | - | - | - |
| bazaar | 1 | 1 | 0 | 0 | - | - | - | - |
| bc-fips | 10 | 10 | 0 | 0 | - | - | - | - |
| bc-java | 4 | 4 | 0 | 0 | - | - | - | - |
| bcpg-jdk12 | 1 | 1 | 0 | 0 | - | - | - | - |
| bcpkix-debug-jdk14 | 1 | 1 | 0 | 0 | - | - | - | - |
| bcpkix-fips | 1 | 1 | 0 | 0 | - | - | - | - |
| bcpkix-jdk18on | 1 | 1 | 0 | 0 | - | - | - | - |
| bcprov-debug-jdk14 | 1 | 1 | 0 | 0 | - | - | - | - |
| bcprov-ext-jdk15on | 1 | 1 | 0 | 0 | - | - | - | - |
| bcprov-jdk12 | 1 | 1 | 0 | 0 | - | - | - | - |
| bcprov-jdk14 | 18 | 18 | 0 | 0 | - | - | - | - |
| bcprov-jdk15on | 4 | 4 | 0 | 0 | - | - | - | - |
| beaker-builder | 3 | 3 | 0 | 0 | - | - | - | - |
| beam-sdks-java-io-mongodb | 1 | 1 | 0 | 0 | - | - | - | - |
| bearychat | 2 | 2 | 0 | 0 | - | - | - | - |
| beetl | 3 | 3 | 0 | 0 | - | - | - | - |
| beetl-core | 1 | 1 | 0 | 0 | - | - | - | - |
| beetl-spring-classic | 1 | 1 | 0 | 0 | - | - | - | - |
| benchmark-evaluator | 2 | 2 | 0 | 0 | - | - | - | - |
| bentoml | 1 | 1 | 0 | 0 | - | - | - | - |
| better-search-replace | 1 | 1 | 0 | 0 | - | - | - | - |
| bigpanda-jenkins | 2 | 2 | 0 | 0 | - | - | - | - |
| biscuit | 1 | 1 | 0 | 0 | - | - | - | - |
| biscuit-java | 1 | 1 | 0 | 0 | - | - | - | - |
| bitbucket-approve | 1 | 1 | 0 | 0 | - | - | - | - |
| bitbucket-oauth | 3 | 3 | 0 | 0 | - | - | - | - |
| bitbucket-push-and-pull-request | 1 | 1 | 0 | 0 | - | - | - | - |
| bitcoinj-core | 1 | 1 | 0 | 0 | - | - | - | - |
| blackduck-hub | 3 | 3 | 0 | 0 | - | - | - | - |
| blade-core-tool | 1 | 1 | 0 | 0 | - | - | - | - |
| blaze-core_2.11 | 1 | 1 | 0 | 0 | - | - | - | - |
| blazemeterjenkinsplugin | 2 | 2 | 0 | 0 | - | - | - | - |
| blueocean | 8 | 8 | 0 | 0 | - | - | - | - |
| blueocean-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| blueocean-pipeline-scm-api | 1 | 1 | 0 | 0 | - | - | - | - |
| blynk-server | 1 | 1 | 0 | 0 | - | - | - | - |
| bmc-rpd | 1 | 1 | 0 | 0 | - | - | - | - |
| bonita-connector-webservice | 1 | 1 | 0 | 0 | - | - | - | - |
| bonita-server | 1 | 1 | 0 | 0 | - | - | - | - |
| bonita-web-server | 1 | 1 | 0 | 0 | - | - | - | - |
| boofcv-core | 1 | 1 | 0 | 0 | - | - | - | - |
| booking | 1 | 1 | 0 | 0 | - | - | - | - |
| bookkeeper-common | 1 | 1 | 0 | 0 | - | - | - | - |
| bootstrap | 7 | 7 | 0 | 0 | - | - | - | - |
| brakeman | 1 | 1 | 0 | 0 | - | - | - | - |
| brcc-core | 1 | 1 | 0 | 0 | - | - | - | - |
| broadleaf | 1 | 1 | 0 | 0 | - | - | - | - |
| brooklyn | 2 | 2 | 0 | 0 | - | - | - | - |
| brooklyn-jsgui | 1 | 1 | 0 | 0 | - | - | - | - |
| Brotli | 1 | 1 | 0 | 1 | linux/windows | cli_version, dpkg, pip, rpm |  | python/CVE-2026-111497/linux/vuls.py |
| browserup-proxy | 1 | 1 | 0 | 0 | - | - | - | - |
| bsh | 1 | 1 | 0 | 0 | - | - | - | - |
| buckminster | 1 | 1 | 0 | 0 | - | - | - | - |
| bugzilla | 1 | 1 | 0 | 0 | - | - | - | - |
| build-environment | 1 | 1 | 0 | 0 | - | - | - | - |
| build-failure-analyzer | 10 | 10 | 0 | 0 | - | - | - | - |
| buildgraph-view | 1 | 1 | 0 | 0 | - | - | - | - |
| build-metrics | 3 | 3 | 0 | 0 | - | - | - | - |
| build-monitor-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| build-notifications | 2 | 2 | 0 | 0 | - | - | - | - |
| build-pipeline-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| build-publisher | 4 | 4 | 0 | 0 | - | - | - | - |
| build-with-parameters | 2 | 2 | 0 | 0 | - | - | - | - |
| bumblebee | 2 | 2 | 0 | 0 | - | - | - | - |
| business-directory-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| butterfly | 1 | 1 | 0 | 0 | - | - | - | - |
| bw-calendar-engine | 1 | 1 | 0 | 0 | - | - | - | - |
| bw-webdav | 1 | 1 | 0 | 0 | - | - | - | - |
| byteguard-build-actions | 2 | 2 | 0 | 0 | - | - | - | - |
| c3p0 | 3 | 3 | 0 | 0 | - | - | - | - |
| cacti | 7 | 7 | 0 | 0 | - | - | - | - |
| cacti server | 0 | 0 | 0 | 7 | linux |  |  | python/CVE-2022-46169/linux/vuls.py |
| calcite-core | 2 | 2 | 0 | 0 | - | - | - | - |
| californium-core | 1 | 1 | 0 | 0 | - | - | - | - |
| caliper-ci | 1 | 1 | 0 | 0 | - | - | - | - |
| call-remote-job-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| camel | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-ahc | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-cassandraql | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-castor | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-coap | 2 | 2 | 0 | 0 | - | - | - | - |
| camel-consul | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-core | 10 | 10 | 0 | 0 | - | - | - | - |
| camel-cxf-rest | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-hessian | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-infinispan | 2 | 2 | 0 | 0 | - | - | - | - |
| camel-jackson | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-jira | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-keycloak | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-leveldb | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-mail | 2 | 2 | 0 | 0 | - | - | - | - |
| camel-mina | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-neo4j | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-netty | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-platform-http-main | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-pqc | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-rabbitmq | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-robotframework | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-snakeyaml | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-sql | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-support | 2 | 2 | 0 | 0 | - | - | - | - |
| camel-undertow | 1 | 1 | 0 | 0 | - | - | - | - |
| camel-xstream | 1 | 1 | 0 | 0 | - | - | - | - |
| canonical | 1 | 1 | 0 | 0 | - | - | - | - |
| carbon-registry | 3 | 3 | 0 | 0 | - | - | - | - |
| cas-client | 1 | 1 | 0 | 0 | - | - | - | - |
| case | 1 | 1 | 0 | 0 | - | - | - | - |
| cas-management-webapp-support | 2 | 2 | 0 | 0 | - | - | - | - |
| cas-plugin | 3 | 3 | 0 | 0 | - | - | - | - |
| Apache Cassandra | 2 | 2 | 0 | 0 | - | - | - | - |
| cassandra-all | 10 | 10 | 0 | 0 | - | - | - | - |
| cassandra-lucene-index-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| cas-server-core-configuration-metadata-repository | 1 | 1 | 0 | 0 | - | - | - | - |
| cas-server-core-services-api | 1 | 1 | 0 | 0 | - | - | - | - |
| cas-server-core-web | 1 | 1 | 0 | 0 | - | - | - | - |
| cas-server-support-otp-mfa-core | 1 | 1 | 0 | 0 | - | - | - | - |
| cas-server-support-x509-core | 1 | 1 | 0 | 0 | - | - | - | - |
| castor | 1 | 1 | 0 | 0 | - | - | - | - |
| catalogic-ecx | 1 | 1 | 0 | 0 | - | - | - | - |
| causeway-commons | 1 | 1 | 0 | 0 | - | - | - | - |
| cave | 1 | 1 | 0 | 0 | - | - | - | - |
| cavisson-ns-nd-integration | 8 | 8 | 0 | 0 | - | - | - | - |
| cayenne-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| cayenne-server | 1 | 1 | 0 | 0 | - | - | - | - |
| cbor | 1 | 1 | 0 | 0 | - | - | - | - |
| cccc | 1 | 1 | 0 | 0 | - | - | - | - |
| ccm | 1 | 1 | 0 | 0 | - | - | - | - |
| cc-tweaked-1.19.3-core | 1 | 1 | 0 | 0 | - | - | - | - |
| cedar-java | 2 | 2 | 0 | 0 | - | - | - | - |
| CentOS Web Panel | 1 | 1 | 0 | 0 | - | - | - | - |
| centraldogma-server | 1 | 1 | 0 | 0 | - | - | - | - |
| centraldogma-server-auth-shiro | 1 | 1 | 0 | 0 | - | - | - | - |
| centreon_web | 2 | 2 | 0 | 2 | linux |  |  | python/CVE-2024-0637/linux/vuls.py |
| chainlit | 1 | 1 | 0 | 0 | - | - | - | - |
| chamilo | 1 | 1 | 0 | 0 | - | - | - | - |
| Chamilo LMS | 0 | 0 | 0 | 1 | linux/windows | proc_cmdline_cwd | package.json, 从package.json文件中提取Chamilo版本号 | python/CVE-2023-34960/linux/vuls.py |
| chancms | 1 | 1 | 0 | 0 | - | - | - | - |
| CHAOS | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2024-30850/linux/vuls.py |
| chaos-monkey | 2 | 2 | 0 | 0 | - | - | - | - |
| chat-base | 1 | 1 | 0 | 0 | - | - | - | - |
| chatroomdemo | 1 | 1 | 0 | 0 | - | - | - | - |
| checkmarx | 4 | 4 | 0 | 0 | - | - | - | - |
| checkstyle | 3 | 3 | 0 | 0 | - | - | - | - |
| chef-identity | 1 | 1 | 0 | 0 | - | - | - | - |
| chosen-views-tabbar | 1 | 1 | 0 | 0 | - | - | - | - |
| ci-game | 1 | 1 | 0 | 0 | - | - | - | - |
| cisco-spark | 1 | 1 | 0 | 0 | - | - | - | - |
| cisco-spark-notifier-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| ci-with-toad-edge | 4 | 4 | 0 | 0 | - | - | - | - |
| claim | 2 | 2 | 0 | 0 | - | - | - | - |
| classgraph | 1 | 1 | 0 | 0 | - | - | - | - |
| Claude | 0 | 0 | 0 | 23 | linux/windows | cli_version, registry_uninstall |  | python/CVE-2025-52882/linux/vuls.py |
| claude-code | 24 | 24 | 0 | 1 | linux/windows | cli_version, registry_uninstall |  | python/CVE-2026-54316/linux/vuls.py |
| clawdbot WebSocket Token Leak | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-25253/linux/vuls.py |
| clearcase-release | 1 | 1 | 0 | 0 | - | - | - | - |
| Cleo | 1 | 1 | 0 | 0 | - | - | - | - |
| cli | 1 | 1 | 0 | 0 | - | - | - | - |
| clickhouse-client | 1 | 1 | 0 | 0 | - | - | - | - |
| client-java | 2 | 2 | 0 | 0 | - | - | - | - |
| clif-performance-testing | 1 | 1 | 0 | 0 | - | - | - | - |
| cling-core | 1 | 1 | 0 | 0 | - | - | - | - |
| clojure | 2 | 2 | 0 | 0 | - | - | - | - |
| cloudbees-bitbucket-branch-source | 4 | 4 | 0 | 0 | - | - | - | - |
| cloudbees-folder | 3 | 3 | 0 | 0 | - | - | - | - |
| cloudbees-jenkins-advisor | 4 | 4 | 0 | 0 | - | - | - | - |
| cloudcoreo-deploytime | 1 | 1 | 0 | 0 | - | - | - | - |
| clouddriver-artifacts | 2 | 2 | 0 | 0 | - | - | - | - |
| clouddriver-artifacts-gitrepo | 1 | 1 | 0 | 0 | - | - | - | - |
| cloudfoundry | 1 | 1 | 0 | 0 | - | - | - | - |
| cloudfoundry-identity-server | 21 | 21 | 0 | 0 | - | - | - | - |
| cloudshare-docker | 1 | 1 | 0 | 0 | - | - | - | - |
| cloud-stats | 1 | 1 | 0 | 0 | - | - | - | - |
| cloudtest | 3 | 3 | 0 | 0 | - | - | - | - |
| cluster-stats | 2 | 2 | 0 | 0 | - | - | - | - |
| cobertura | 2 | 2 | 0 | 0 | - | - | - | - |
| cocoon | 2 | 2 | 0 | 0 | - | - | - | - |
| cocoon-forms-impl | 1 | 1 | 0 | 0 | - | - | - | - |
| codescan | 1 | 1 | 0 | 0 | - | - | - | - |
| code-coverage-api | 3 | 3 | 0 | 0 | - | - | - | - |
| codedeploy | 2 | 2 | 0 | 0 | - | - | - | - |
| codedx | 5 | 5 | 0 | 0 | - | - | - | - |
| codefresh | 1 | 1 | 0 | 0 | - | - | - | - |
| codenameone-core | 1 | 1 | 0 | 0 | - | - | - | - |
| coderider-kilo | 1 | 1 | 0 | 1 | linux/windows |  |  | python/CVE-2026-30302/linux/vuls.py |
| collabnet | 2 | 2 | 0 | 0 | - | - | - | - |
| com.alibaba:fastjson | 1 | 1 | 0 | 0 | - | - | - | - |
| com.alibaba.nacos:nacos-common | 1 | 1 | 0 | 0 | - | - | - | - |
| cometd-java-oort | 1 | 1 | 0 | 0 | - | - | - | - |
| cometd-java-server-common | 1 | 1 | 0 | 0 | - | - | - | - |
| ComfyUI-Manager | 2 | 2 | 0 | 2 | linux/windows | proc_cmdline_cwd |  | python/CVE-2025-67303/linux/vuls.py |
| com.gradle.plugin-publish.gradle.plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.account.admin.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.adaptive.media.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.asset.display.page.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.asset.taglib | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.batch.engine.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.blogs.item.selector.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.blogs.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.calendar.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.calendar.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.captcha.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.change.tracking.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.change.tracking.web | 4 | 4 | 0 | 0 | - | - | - | - |
| com.liferay.client.extension.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.comment.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.account.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.address.content.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.catalog.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.order.content.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.order.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.product.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.product.type.virtual.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.commerce.shop.by.diagram.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.configuration.admin.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.contacts.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.dynamic.data.mapping.form.field.type | 3 | 3 | 0 | 0 | - | - | - | - |
| com.liferay.dynamic.data.mapping.form.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.dynamic.data.mapping.item.selector.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.dynamic.data.mapping.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.expando.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.flags.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.frontend.editor.ckeditor.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.frontend.js.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.frontend.taglib.clay | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.headless.admin.workflow.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.headless.builder.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.headless.discovery.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.info.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.item.selector.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.journal.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.journal.taglib | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.journal.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.knowledge.base.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.layout.admin.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.layout.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.layout.taglib | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.layout.type.controller.display.page | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.login.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.marketplace.app.manager.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.mentions.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.multi.factor.authentication.timebased.otp.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.object.service | 3 | 3 | 0 | 0 | - | - | - | - |
| com.liferay.object.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.organizations.item.selector.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.plugins.admin.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.cluster.multiple | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.impl | 18 | 18 | 0 | 0 | - | - | - | - |
| com.liferay.portal.kernel | 5 | 5 | 0 | 0 | - | - | - | - |
| com.liferay.portal.search | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.search.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.portal.security.audit.event.generators.user.management | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.security.audit.storage.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.security.auth.verifier | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.security.ldap.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.security.sso.openid.connect.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.template.freemarker | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.tools.bundle.support | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.vulcan.api | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.vulcan.impl | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.portal.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.workflow.kaleo.designer.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.portal.workflow.kaleo.forms.web | 2 | 2 | 0 | 0 | - | - | - | - |
| com.liferay.portal.workflow.kaleo.runtime.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.portal.workflow.kaleo.runtime.integration.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.product.navigation.control.menu.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.roles.selector.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.saml.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.search.experiences.service | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.server.admin.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.site.admin.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.site.navigation.menu.item.asset.vocabulary | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.style.book.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.ticket.workspace | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.users.admin.web | 1 | 1 | 0 | 0 | - | - | - | - |
| com.liferay.util.java | 2 | 2 | 0 | 0 | - | - | - | - |
| common | 2 | 2 | 0 | 0 | - | - | - | - |
| commons | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Commons BCEL | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-beanutils | 3 | 3 | 0 | 0 | - | - | - | - |
| commons-collections | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-collections:commons-collections | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-compress | 10 | 10 | 0 | 0 | - | - | - | - |
| commons-configuration | 3 | 3 | 0 | 0 | - | - | - | - |
| commons-configuration2 | 4 | 4 | 0 | 0 | - | - | - | - |
| commons-email | 2 | 2 | 0 | 0 | - | - | - | - |
| commons-fileupload | 6 | 6 | 0 | 0 | - | - | - | - |
| commons-httpclient | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-io | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-jelly | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Commons JXPath | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-lang | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-net | 1 | 1 | 0 | 0 | - | - | - | - |
| Commons SCXML | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Commons Text | 1 | 1 | 0 | 0 | - | - | - | - |
| commons-vfs2 | 2 | 2 | 0 | 0 | - | - | - | - |
| com.orientechnologies:orientdb-core | 1 | 1 | 0 | 0 | - | - | - | - |
| compact-columns | 1 | 1 | 0 | 0 | - | - | - | - |
| compatibility-action-storage | 1 | 1 | 0 | 0 | - | - | - | - |
| computer-queue-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| compuware-common-configuration | 1 | 1 | 0 | 0 | - | - | - | - |
| compuware-ispw-operations | 2 | 2 | 0 | 0 | - | - | - | - |
| compuware-scm-downloader | 2 | 2 | 0 | 0 | - | - | - | - |
| compuware-strobe-measurement | 1 | 1 | 0 | 0 | - | - | - | - |
| compuware-topaz-for-total-test | 4 | 4 | 0 | 0 | - | - | - | - |
| compuware-topaz-utilities | 2 | 2 | 0 | 0 | - | - | - | - |
| compuware-xpediter-code-coverage | 2 | 2 | 0 | 0 | - | - | - | - |
| compuware-zadviser-api | 1 | 1 | 0 | 0 | - | - | - | - |
| concord-common | 1 | 1 | 0 | 0 | - | - | - | - |
| conductor-core | 2 | 2 | 0 | 0 | - | - | - | - |
| config-file-provider | 9 | 9 | 0 | 0 | - | - | - | - |
| config-rotator | 1 | 1 | 0 | 0 | - | - | - | - |
| configuration-as-code | 9 | 9 | 0 | 0 | - | - | - | - |
| Configuration Manager | 1 | 1 | 0 | 0 | - | - | - | - |
| configurationslicing | 1 | 1 | 0 | 0 | - | - | - | - |
| confluence-publisher | 1 | 1 | 0 | 0 | - | - | - | - |
| conjur-credentials | 3 | 3 | 0 | 0 | - | - | - | - |
| connect | 1 | 1 | 0 | 0 | - | - | - | - |
| connector | 1 | 1 | 0 | 0 | - | - | - | - |
| connector-core | 1 | 1 | 0 | 0 | - | - | - | - |
| cons3rt | 4 | 4 | 0 | 0 | - | - | - | - |
| console | 3 | 3 | 0 | 0 | - | - | - | - |
| console-cluster-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| console-common | 4 | 4 | 0 | 0 | - | - | - | - |
| consul-kv-builder | 2 | 2 | 0 | 0 | - | - | - | - |
| continuum | 1 | 1 | 0 | 0 | - | - | - | - |
| contrast-continuous-application-security | 1 | 1 | 0 | 0 | - | - | - | - |
| convertigo-mobile-platform | 4 | 4 | 0 | 0 | - | - | - | - |
| convert-to-pipeline | 2 | 2 | 0 | 0 | - | - | - | - |
| cookiejar | 1 | 1 | 0 | 0 | - | - | - | - |
| copr | 1 | 1 | 0 | 0 | - | - | - | - |
| copyartifact | 1 | 1 | 0 | 0 | - | - | - | - |
| copy-data-to-workspace-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| copy-to-slave | 1 | 1 | 0 | 0 | - | - | - | - |
| core | 4 | 4 | 0 | 0 | - | - | - | - |
| core_2.11 | 1 | 1 | 0 | 0 | - | - | - | - |
| core_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| Coremail | 1 | 0 | 1 | 0 | - | - | - | - |
| core.wcm.components.core | 1 | 1 | 0 | 0 | - | - | - | - |
| cosmos | 1 | 1 | 0 | 0 | - | - | - | - |
| CouchDB | 2 | 1 | 1 | 0 | - | - | - | - |
| couchdb-statistics | 1 | 1 | 0 | 0 | - | - | - | - |
| covcomplplot | 2 | 2 | 0 | 0 | - | - | - | - |
| coverage | 1 | 1 | 0 | 0 | - | - | - | - |
| coverity | 4 | 4 | 0 | 0 | - | - | - | - |
| cPanel | 1 | 1 | 0 | 0 | - | - | - | - |
| cPanel WHM | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-41940/linux/vuls.py |
| cppcheck | 1 | 1 | 0 | 0 | - | - | - | - |
| cppncss | 1 | 1 | 0 | 0 | - | - | - | - |
| Craft CMS | 5 | 5 | 0 | 1 | linux |  |  | python/CVE-2023-41892/linux/vuls.py |
| craftercms | 4 | 4 | 0 | 0 | - | - | - | - |
| crafter-core | 3 | 3 | 0 | 0 | - | - | - | - |
| crafter-engine | 1 | 1 | 0 | 0 | - | - | - | - |
| crafter-search | 1 | 1 | 0 | 0 | - | - | - | - |
| crafter-studio | 10 | 10 | 0 | 0 | - | - | - | - |
| crap4j | 1 | 1 | 0 | 0 | - | - | - | - |
| crate | 3 | 3 | 0 | 0 | - | - | - | - |
| Crater Invoice | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2024-55556/linux/vuls.py |
| Crawl4AI | 1 | 1 | 0 | 1 | linux/windows | docker, pip, proc_cmdline_cwd, wmic_cim |  | python/CVE-2026-53753/linux/vuls.py |
| credentials | 5 | 5 | 0 | 0 | - | - | - | - |
| credentials-binding | 7 | 7 | 0 | 0 | - | - | - | - |
| crittercism-dsym | 1 | 1 | 0 | 0 | - | - | - | - |
| CRMEB | 1 | 0 | 1 | 0 | - | - | - | - |
| cron-utils | 2 | 2 | 0 | 0 | - | - | - | - |
| crowd | 1 | 1 | 0 | 0 | - | - | - | - |
| crowd2 | 2 | 2 | 0 | 0 | - | - | - | - |
| crushftp | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd | __version.txt | python/CVE-2025-31161/linux/vuls.py |
| CrushFTP   (Windows) | 0 | 0 | 0 | 1 | windows |  | __version.txt | python/CVE-2025-31161/windows/vuls.py |
| crx-content-package-deployer | 4 | 4 | 0 | 0 | - | - | - | - |
| cryptacular | 1 | 1 | 0 | 0 | - | - | - | - |
| cryptomove | 1 | 1 | 0 | 0 | - | - | - | - |
| csrfguard | 1 | 1 | 0 | 0 | - | - | - | - |
| cuba-core | 1 | 1 | 0 | 0 | - | - | - | - |
| cuba-web-toolkit | 1 | 1 | 0 | 0 | - | - | - | - |
| cucumber-living-documentation | 1 | 1 | 0 | 0 | - | - | - | - |
| curekit | 1 | 1 | 0 | 0 | - | - | - | - |
| curseforge-publisher | 2 | 2 | 0 | 0 | - | - | - | - |
| Cursor | 19 | 19 | 0 | 21 | linux/windows | cli_version, registry_uninstall |  | python/CVE-2025-32018/linux/vuls.py |
| custom-build-properties | 1 | 1 | 0 | 0 | - | - | - | - |
| custom-checkbox-parameter | 2 | 2 | 0 | 0 | - | - | - | - |
| custom-job-icon | 1 | 1 | 0 | 0 | - | - | - | - |
| cvs | 3 | 3 | 0 | 0 | - | - | - | - |
| cxf | 7 | 7 | 0 | 0 | - | - | - | - |
| cxf-core | 11 | 11 | 0 | 0 | - | - | - | - |
| cxf-rt-databinding-aegis | 1 | 1 | 0 | 0 | - | - | - | - |
| cxf-rt-frontend-jaxrs | 4 | 4 | 0 | 0 | - | - | - | - |
| cxf-rt-management | 1 | 1 | 0 | 0 | - | - | - | - |
| cxf-rt-rs-security-jose | 1 | 1 | 0 | 0 | - | - | - | - |
| cxf-rt-rs-security-sso-saml | 1 | 1 | 0 | 0 | - | - | - | - |
| cxf-rt-rs-service-description | 1 | 1 | 0 | 0 | - | - | - | - |
| cxf-rt-transports-http | 2 | 2 | 0 | 0 | - | - | - | - |
| cxf-rt-transports-jms | 2 | 2 | 0 | 0 | - | - | - | - |
| cxf-rt-ws-security | 1 | 1 | 0 | 0 | - | - | - | - |
| cxf-rt-ws-transfer | 1 | 1 | 0 | 0 | - | - | - | - |
| cxf-services-xkms-x509-repo-ldap | 1 | 1 | 0 | 0 | - | - | - | - |
| CyberPanel | 2 | 1 | 1 | 1 | linux |  | version.txt | python/CVE-2024-51378/linux/vuls.py |
| cyclonedx-core-java | 2 | 2 | 0 | 0 | - | - | - | - |
| Dameng Database | 0 | 0 | 0 | 2 | linux |  |  | python/CNVD-2024-12451/linux/vuls.py |
| dashboard-view | 3 | 3 | 0 | 0 | - | - | - | - |
| database | 7 | 7 | 0 | 0 | - | - | - | - |
| databricks-jdbc | 1 | 1 | 0 | 0 | - | - | - | - |
| datadog | 2 | 2 | 0 | 0 | - | - | - | - |
| datadog-api-client | 1 | 1 | 0 | 0 | - | - | - | - |
| dataease | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2025-49001/linux/vuls.py |
| Dataease H2 | 1 | 1 | 0 | 0 | - | - | - | - |
| dataease-plugin-common | 7 | 7 | 0 | 0 | - | - | - | - |
| datatheorem-mobile-app-security | 1 | 1 | 0 | 0 | - | - | - | - |
| date-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| datomic-free | 1 | 1 | 0 | 0 | - | - | - | - |
| dbcharts | 3 | 3 | 0 | 0 | - | - | - | - |
| Apache DB DdlUtils | 1 | 1 | 0 | 0 | - | - | - | - |
| dd-java-agent | 1 | 1 | 0 | 0 | - | - | - | - |
| dd-plist | 1 | 1 | 0 | 0 | - | - | - | - |
| deadmanssnitch | 2 | 2 | 0 | 0 | - | - | - | - |
| debezium-connector-mysql | 1 | 1 | 0 | 0 | - | - | - | - |
| debian | 1 | 1 | 0 | 0 | - | - | - | - |
| debian-package-builder | 2 | 2 | 0 | 0 | - | - | - | - |
| description-column-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| delete-log-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| delight-nashorn-sandbox | 1 | 1 | 0 | 0 | - | - | - | - |
| delivery-pipeline-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| delphix | 5 | 5 | 0 | 0 | - | - | - | - |
| deltaspike | 1 | 1 | 0 | 0 | - | - | - | - |
| dependency-check-ant | 1 | 1 | 0 | 0 | - | - | - | - |
| dependency-check-jenkins-plugin | 3 | 3 | 0 | 0 | - | - | - | - |
| dependency-check-maven | 1 | 1 | 0 | 0 | - | - | - | - |
| dependency-track | 2 | 2 | 0 | 0 | - | - | - | - |
| depgraph-view | 2 | 2 | 0 | 0 | - | - | - | - |
| depicter | 1 | 1 | 0 | 0 | - | - | - | - |
| deploy | 1 | 1 | 0 | 0 | - | - | - | - |
| deployer-framework | 4 | 4 | 0 | 0 | - | - | - | - |
| deployhub | 2 | 2 | 0 | 0 | - | - | - | - |
| deployit-plugin | 6 | 6 | 0 | 0 | - | - | - | - |
| derby | 7 | 7 | 0 | 0 | - | - | - | - |
| detekt-core | 1 | 1 | 0 | 0 | - | - | - | - |
| de.tudarmstadt.ukp.dkpro.core.api.datasets-asl | 1 | 1 | 0 | 0 | - | - | - | - |
| dgraph | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2026-34976/linux/vuls.py |
| diawi-upload | 1 | 1 | 0 | 0 | - | - | - | - |
| dicer | 1 | 1 | 0 | 0 | - | - | - | - |
| Dify sandbox | 1 | 1 | 0 | 0 | - | - | - | - |
| digdag-server | 1 | 1 | 0 | 0 | - | - | - | - |
| digitalocean-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| dimensionsscm | 3 | 3 | 0 | 0 | - | - | - | - |
| dingding-json-pusher | 2 | 2 | 0 | 0 | - | - | - | - |
| dingding-notifications | 2 | 2 | 0 | 0 | - | - | - | - |
| discovery | 3 | 3 | 0 | 0 | - | - | - | - |
| distfork | 1 | 1 | 0 | 0 | - | - | - | - |
| distribution-karaf | 1 | 1 | 0 | 0 | - | - | - | - |
| ditto | 1 | 1 | 0 | 0 | - | - | - | - |
| scandium | 1 | 1 | 0 | 0 | - | - | - | - |
| Django | 5 | 5 | 0 | 0 | - | - | - | - |
| Django SQL | 2 | 2 | 0 | 0 | - | - | - | - |
| dl4j-examples | 1 | 1 | 0 | 0 | - | - | - | - |
| dmdb | 2 | 2 | 0 | 0 | - | - | - | - |
| dnsjava | 1 | 1 | 0 | 0 | - | - | - | - |
| Docker | 5 | 4 | 1 | 1 | linux | cli_version |  | python/CVE-2026-17106/linux/vuls.py |
| docker-build-step | 2 | 2 | 0 | 0 | - | - | - | - |
| docker-commons | 2 | 2 | 0 | 0 | - | - | - | - |
| Docker containerd | 1 | 1 | 0 | 0 | - | - | - | - |
| Docker daemon API | 1 | 0 | 1 | 0 | - | - | - | - |
| Docker Desktop | 2 | 2 | 0 | 3 | windows | registry_uninstall |  | python/CVE-2019-15752/windows/vuls.py |
| dockerhub-notification | 1 | 1 | 0 | 0 | - | - | - | - |
| docker-plugin | 3 | 3 | 0 | 0 | - | - | - | - |
| docker-swarm | 1 | 1 | 0 | 0 | - | - | - | - |
| DocsGPT | 1 | 1 | 0 | 0 | - | - | - | - |
| documenten-api | 1 | 1 | 0 | 0 | - | - | - | - |
| dojo | 2 | 2 | 0 | 0 | - | - | - | - |
| dokan-pro | 1 | 1 | 0 | 0 | - | - | - | - |
| Dokploy | 1 | 1 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2026-24841/linux/vuls.py |
| doktor | 1 | 1 | 0 | 0 | - | - | - | - |
| dolphinscheduler | 17 | 17 | 0 | 0 | - | - | - | - |
| dolphinscheduler-alert-plugins | 1 | 1 | 0 | 0 | - | - | - | - |
| dolphinscheduler-api | 8 | 8 | 0 | 0 | - | - | - | - |
| dolphinscheduler-common | 1 | 1 | 0 | 0 | - | - | - | - |
| dolphinscheduler-master | 2 | 2 | 0 | 0 | - | - | - | - |
| dolphinscheduler-server | 1 | 1 | 0 | 0 | - | - | - | - |
| dolphinscheduler-task-api | 1 | 1 | 0 | 0 | - | - | - | - |
| dom4j | 2 | 2 | 0 | 0 | - | - | - | - |
| dotci | 3 | 3 | 0 | 0 | - | - | - | - |
| dotcms | 1 | 1 | 0 | 0 | - | - | - | - |
| DotNetNuke | 3 | 3 | 0 | 3 | linux/windows |  |  | python/CVE-2017-9822/linux/vuls.py |
| drill-common | 1 | 1 | 0 | 0 | - | - | - | - |
| drill-java-exec | 1 | 1 | 0 | 0 | - | - | - | - |
| drools-core | 4 | 4 | 0 | 0 | - | - | - | - |
| dropwizard-validation | 2 | 2 | 0 | 0 | - | - | - | - |
| druid | 10 | 10 | 0 | 0 | - | - | - | - |
| druid-basic-security | 1 | 1 | 0 | 0 | - | - | - | - |
| Druid Monitor | 1 | 0 | 1 | 0 | - | - | - | - |
| druid-pac4j | 1 | 1 | 0 | 0 | - | - | - | - |
| Drupal | 6 | 6 | 0 | 4 | linux/windows | proc_cmdline_cwd |  | python/CVE-2018-7602/linux/vuls.py |
| Drupal before 7.58, 8.x before 8.3.9, 8.4.x before 8.4.6, and 8.5.x before 8.5.1 allows remote attackers to execute arbitrary code because of an issue affecting multiple subsystems with default or common module configurations. This is a critical RCE known as Drupalgeddon2. | 0 | 0 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2018-7600/linux/vuls.py |
| dry | 2 | 2 | 0 | 0 | - | - | - | - |
| dset | 1 | 1 | 0 | 0 | - | - | - | - |
| dsf-bpe-process-api-v2 | 1 | 1 | 0 | 0 | - | - | - | - |
| dsf-bpe-server | 1 | 1 | 0 | 0 | - | - | - | - |
| dspace-api | 4 | 4 | 0 | 0 | - | - | - | - |
| dspace-jspui | 5 | 5 | 0 | 0 | - | - | - | - |
| dspace-server-webapp | 1 | 1 | 0 | 0 | - | - | - | - |
| dspace-xmlui | 2 | 2 | 0 | 0 | - | - | - | - |
| dssp-client | 1 | 1 | 0 | 0 | - | - | - | - |
| dubbo | 18 | 18 | 0 | 0 | - | - | - | - |
| dubbo-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| duke | 1 | 1 | 0 | 0 | - | - | - | - |
| dwr | 4 | 4 | 0 | 0 | - | - | - | - |
| dynamic-datasource-spring | 1 | 1 | 0 | 0 | - | - | - | - |
| dynamic_extended_choice_parameter | 3 | 3 | 0 | 0 | - | - | - | - |
| dynatrace-dashboard | 3 | 3 | 0 | 0 | - | - | - | - |
| eagle-tester | 1 | 1 | 0 | 0 | - | - | - | - |
| ease-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| easy-digital-downloads | 1 | 1 | 0 | 0 | - | - | - | - |
| easyqa | 3 | 3 | 0 | 0 | - | - | - | - |
| easy-rules-mvel | 1 | 1 | 0 | 0 | - | - | - | - |
| ec2 | 8 | 8 | 0 | 0 | - | - | - | - |
| ec2-deployment-dashboard | 6 | 6 | 0 | 0 | - | - | - | - |
| echarts-api | 2 | 2 | 0 | 0 | - | - | - | - |
| echo-pipelinetriggers | 1 | 1 | 0 | 0 | - | - | - | - |
| Eclipse Jetty | 2 | 2 | 0 | 0 | - | - | - | - |
| ecs-publisher | 1 | 1 | 0 | 0 | - | - | - | - |
| ecutest | 3 | 3 | 0 | 0 | - | - | - | - |
| eddsa | 1 | 1 | 0 | 0 | - | - | - | - |
| EfroTech Timetrax | 1 | 0 | 1 | 0 | - | - | - | - |
| eggplant-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| eggplant-runner | 1 | 1 | 0 | 0 | - | - | - | - |
| eiffel-broadcaster | 1 | 1 | 0 | 0 | - | - | - | - |
| elastest | 3 | 3 | 0 | 0 | - | - | - | - |
| elasticbox | 3 | 3 | 0 | 0 | - | - | - | - |
| elasticsearch | 45 | 44 | 1 | 1 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2015-1427/linux/vuls.py |
| elasticsearch-hadoop | 1 | 1 | 0 | 0 | - | - | - | - |
| elasticsearch-query | 1 | 1 | 0 | 0 | - | - | - | - |
| elasticsearch-rest-client | 1 | 1 | 0 | 0 | - | - | - | - |
| electricflow | 9 | 9 | 0 | 0 | - | - | - | - |
| elide-core | 1 | 1 | 0 | 0 | - | - | - | - |
| elide-datastore-aggregation | 1 | 1 | 0 | 0 | - | - | - | - |
| eloyente | 1 | 1 | 0 | 0 | - | - | - | - |
| el-ri | 1 | 1 | 0 | 0 | - | - | - | - |
| email-ext | 11 | 11 | 0 | 0 | - | - | - | - |
| email-subscribers | 1 | 1 | 0 | 0 | - | - | - | - |
| embeddable-build-status | 3 | 3 | 0 | 0 | - | - | - | - |
| embeddable-build-status-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| embedthis | 1 | 1 | 0 | 0 | - | - | - | - |
| embotics-vcommander | 2 | 2 | 0 | 0 | - | - | - | - |
| emissary | 6 | 6 | 0 | 0 | - | - | - | - |
| Enclave | 1 | 1 | 0 | 1 | linux/windows | npm | package.json | python/CVE-2026-27597/linux/vuls.py |
| environment-dashboard | 1 | 1 | 0 | 0 | - | - | - | - |
| environment-manager | 1 | 1 | 0 | 0 | - | - | - | - |
| epa4all-client | 3 | 3 | 0 | 0 | - | - | - | - |
| epa4all-rest-service | 1 | 1 | 0 | 0 | - | - | - | - |
| EPyT-Flow | 1 | 1 | 0 | 1 | linux/windows | pip |  | python/CVE-2026-25632/linux/vuls.py |
| eramba | 1 | 1 | 0 | 1 | linux |  | VERSION, 解析eramba的VERSION文件获取版本号 | python/CVE-2023-36255/linux/vuls.py |
| Erlang | 1 | 1 | 0 | 0 | - | - | - | - |
| Erlang/OTP | 0 | 0 | 0 | 1 | linux/windows | proc_cmdline_cwd, registry_uninstall |  | python/CVE-2025-32433/linux/vuls.py |
| erupt | 1 | 1 | 0 | 0 | - | - | - | - |
| esapi | 4 | 4 | 0 | 0 | - | - | - | - |
| esigate-core | 1 | 1 | 0 | 0 | - | - | - | - |
| Etcd | 1 | 0 | 1 | 0 | - | - | - | - |
| ethereumj-core | 1 | 1 | 0 | 0 | - | - | - | - |
| eucalyptus | 1 | 1 | 0 | 0 | - | - | - | - |
| eventmesh-connector-rabbitmq | 1 | 1 | 0 | 0 | - | - | - | - |
| eventmesh-meta-raft | 1 | 1 | 0 | 0 | - | - | - | - |
| eventmesh-runtime | 1 | 1 | 0 | 0 | - | - | - | - |
| evm | 1 | 1 | 0 | 0 | - | - | - | - |
| Exchange | 1 | 1 | 0 | 0 | - | - | - | - |
| Exchange Server | 20 | 20 | 0 | 0 | - | - | - | - |
| exclusion | 1 | 1 | 0 | 0 | - | - | - | - |
| executorch-android | 6 | 6 | 0 | 0 | - | - | - | - |
| ExifTool | 1 | 1 | 0 | 1 | linux/windows |  |  | python/CVE-2021-22204/linux/vuls.py |
| Exim | 5 | 5 | 0 | 1 | linux |  |  | python/CVE-2019-16928/linux/vuls.py |
| Exim buffer overflow | 0 | 0 | 0 | 1 | linux | cli_version |  | python/CVE-2018-6789/linux/vuls.py |
| Exim remote command execution | 0 | 0 | 0 | 1 | linux | cli_version |  | python/CVE-2019-10149/linux/vuls.py |
| exist-core | 1 | 1 | 0 | 0 | - | - | - | - |
| express-fileupload | 1 | 1 | 0 | 1 | linux/windows | npm, proc_cmdline_cwd |  | python/CVE-2020-7699/linux/vuls.py |
| extended-choice-parameter | 5 | 5 | 0 | 0 | - | - | - | - |
| extensible-choice-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| extensions | 1 | 1 | 0 | 0 | - | - | - | - |
| extensivetesting | 1 | 1 | 0 | 0 | - | - | - | - |
| external-monitor-job | 2 | 2 | 0 | 0 | - | - | - | - |
| extra-columns | 2 | 2 | 0 | 0 | - | - | - | - |
| extreme-feedback | 1 | 1 | 0 | 0 | - | - | - | - |
| F5 BIG-IP | 2 | 2 | 0 | 0 | - | - | - | - |
| F5 NGINX Controller | 1 | 1 | 0 | 0 | - | - | - | - |
| fabric8-maven-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| fabric-beta-publisher | 1 | 1 | 0 | 0 | - | - | - | - |
| fabric-chaincode-shim | 1 | 1 | 0 | 0 | - | - | - | - |
| fabric-sdk-java | 1 | 1 | 0 | 0 | - | - | - | - |
| fail2ban | 1 | 1 | 0 | 0 | - | - | - | - |
| failedjobdeactivator | 2 | 2 | 0 | 0 | - | - | - | - |
| fastasyncworldedit-bukkit | 1 | 1 | 0 | 0 | - | - | - | - |
| FasterXML jackson-databind | 4 | 4 | 0 | 0 | - | - | - | - |
| Fastjson | 9 | 9 | 0 | 1 | linux | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2022-25845/linux/vuls.py |
| fastjson   (Windows) | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2022-25845/windows/vuls.py |
| fastmcp | 6 | 6 | 0 | 1 | linux/windows | pip |  | python/CVE-2026-32871/linux/vuls.py |
| fastmcp command injection   (Linux) | 0 | 0 | 0 | 2 | linux | pip |  | python/CVE-2025-62801/linux/vuls.py |
| fastmcp command injection   (Windows) | 0 | 0 | 0 | 2 | windows | pip |  | python/CVE-2025-62801/windows/vuls.py |
| fastmcp confused deputy   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-27124/linux/vuls.py |
| fastmcp confused deputy   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-27124/windows/vuls.py |
| fastmcp reflected XSS   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2025-62800/linux/vuls.py |
| fastmcp reflected XSS   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2025-62800/windows/vuls.py |
| fastmcp token mis-issuance   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2025-69196/linux/vuls.py |
| fastmcp token mis-issuance   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2025-69196/windows/vuls.py |
| favorite | 3 | 3 | 0 | 0 | - | - | - | - |
| favorite-view | 1 | 1 | 0 | 0 | - | - | - | - |
| fediz-core | 1 | 1 | 0 | 0 | - | - | - | - |
| fediz-jetty8 | 2 | 2 | 0 | 0 | - | - | - | - |
| fediz-oidc | 1 | 1 | 0 | 0 | - | - | - | - |
| fediz-spring | 2 | 2 | 0 | 0 | - | - | - | - |
| fedoraproject | 2 | 2 | 0 | 0 | - | - | - | - |
| fess | 2 | 2 | 0 | 0 | - | - | - | - |
| ff4j-core | 1 | 1 | 0 | 0 | - | - | - | - |
| fields | 1 | 1 | 0 | 0 | - | - | - | - |
| filebrowser | 2 | 2 | 0 | 1 | linux/windows |  |  | python/CVE-2026-32760/linux/vuls.py |
| file-parameters | 1 | 1 | 0 | 0 | - | - | - | - |
| files-found-trigger | 1 | 1 | 0 | 0 | - | - | - | - |
| filesystem-list-parameter-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| filesystem_scm | 1 | 1 | 0 | 0 | - | - | - | - |
| findbugs | 1 | 1 | 0 | 0 | - | - | - | - |
| fireline | 2 | 2 | 0 | 0 | - | - | - | - |
| fitnesse | 7 | 7 | 0 | 0 | - | - | - | - |
| flaky-test-handler | 3 | 3 | 0 | 0 | - | - | - | - |
| flex-messaging-core | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Flink | 2 | 1 | 1 | 0 | - | - | - | - |
| flink-cdc-pipeline-connectors | 1 | 1 | 0 | 0 | - | - | - | - |
| flink-core | 1 | 1 | 0 | 0 | - | - | - | - |
| flink-table-api-java | 1 | 1 | 0 | 0 | - | - | - | - |
| flink-tsfile-connector | 1 | 1 | 0 | 0 | - | - | - | - |
| flow-gradle-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| Flowise | 46 | 46 | 0 | 0 | - | - | - | - |
| FlowiseAI | 0 | 0 | 0 | 46 | linux/windows | cli_version, npm | 检查package.json中的flowise依赖版本 | python/CVE-2025-26319/linux/vuls.py |
| flow-project | 1 | 1 | 0 | 0 | - | - | - | - |
| flow-server | 10 | 10 | 0 | 0 | - | - | - | - |
| Fluentd | 1 | 1 | 0 | 1 | linux | cli_version, dpkg, gem |  | python/CVE-2026-44024/linux/vuls.py |
| Apache Flume | 2 | 2 | 0 | 0 | - | - | - | - |
| flume-jms-source | 1 | 1 | 0 | 0 | - | - | - | - |
| fogbugz | 1 | 1 | 0 | 0 | - | - | - | - |
| fogproject | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2024-39914/linux/vuls.py |
| folder-auth | 2 | 2 | 0 | 0 | - | - | - | - |
| fop | 1 | 1 | 0 | 0 | - | - | - | - |
| fop-core | 1 | 1 | 0 | 0 | - | - | - | - |
| ForgeRock Access Manager | 1 | 1 | 0 | 0 | - | - | - | - |
| form | 1 | 1 | 0 | 0 | - | - | - | - |
| fortify | 5 | 5 | 0 | 0 | - | - | - | - |
| fortify-cloudscan-jenkins-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| fortify-on-demand-uploader | 6 | 6 | 0 | 0 | - | - | - | - |
| Fortinet Fortiweb | 1 | 0 | 1 | 0 | - | - | - | - |
| Fortra FileCatalyst | 1 | 1 | 0 | 0 | - | - | - | - |
| Fortra GoAnywhere MFT | 1 | 1 | 0 | 0 | - | - | - | - |
| Fortra GoAnywhere MFT Remote Code Execution | 0 | 0 | 0 | 1 | linux/windows | jar_maps_fd | MANIFEST_VERSION_PAETTEN, MAVEN_VERSION_PAETTEN | python/CVE-2023-0669/linux/vuls.py |
| forum | 1 | 1 | 0 | 0 | - | - | - | - |
| fory-core | 1 | 1 | 0 | 0 | - | - | - | - |
| FoxCMS | 1 | 1 | 0 | 1 | linux/windows |  |  | python/CVE-2025-29306/linux/vuls.py |
| Foxit PDF | 1 | 1 | 0 | 0 | - | - | - | - |
| FreePBX | 3 | 3 | 0 | 3 | linux | cli_version |  | python/CVE-2019-19006/linux/vuls.py |
| freetype | 1 | 1 | 0 | 0 | - | - | - | - |
| FreeType   (ubuntu/debian/rhel) | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2025-27363/linux/vuls.py |
| fr.opensagres.xdocreport.document | 1 | 1 | 0 | 0 | - | - | - | - |
| fr.opensagres.xdocreport.template.freemarker | 1 | 1 | 0 | 0 | - | - | - | - |
| frugal-testing | 2 | 2 | 0 | 0 | - | - | - | - |
| fs2-io | 1 | 1 | 0 | 0 | - | - | - | - |
| fs2-io_0.26 | 1 | 1 | 0 | 0 | - | - | - | - |
| fstrigger | 1 | 1 | 0 | 0 | - | - | - | - |
| ftppublisher | 3 | 3 | 0 | 0 | - | - | - | - |
| FUEL CMS | 1 | 1 | 0 | 1 | linux/windows | wmic_cim |  | python/CVE-2020-17463/linux/vuls.py |
| FunAdmin | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2023-24775/linux/vuls.py |
| fusionauth-java-client | 1 | 1 | 0 | 0 | - | - | - | - |
| FUXA | 2 | 2 | 0 | 2 | linux | proc_cmdline_cwd | package.json | python/CVE-2023-31719/linux/vuls.py |
| gateway-provider-identity-assertion-common | 1 | 1 | 0 | 0 | - | - | - | - |
| gateway-service-knoxsso | 1 | 1 | 0 | 0 | - | - | - | - |
| gatling | 2 | 2 | 0 | 0 | - | - | - | - |
| GBase | 1 | 1 | 0 | 0 | - | - | - | - |
| gcal | 1 | 1 | 0 | 0 | - | - | - | - |
| gcm-notification | 1 | 1 | 0 | 0 | - | - | - | - |
| gearman-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| gem-publisher | 1 | 1 | 0 | 0 | - | - | - | - |
| generic-webhook-trigger | 3 | 3 | 0 | 0 | - | - | - | - |
| genie-web | 1 | 1 | 0 | 0 | - | - | - | - |
| genson | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Geode | 2 | 2 | 0 | 0 | - | - | - | - |
| geode-core | 15 | 15 | 0 | 0 | - | - | - | - |
| geode-web | 1 | 1 | 0 | 0 | - | - | - | - |
| geode-web-api | 1 | 1 | 0 | 0 | - | - | - | - |
| GeoServer | 6 | 6 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2025-30220/linux/vuls.py |
| geronimo | 1 | 1 | 0 | 0 | - | - | - | - |
| geronimo-console-standard | 1 | 1 | 0 | 0 | - | - | - | - |
| geronimo-jmx-remoting | 1 | 1 | 0 | 0 | - | - | - | - |
| gerrit-plugin-api | 1 | 1 | 0 | 0 | - | - | - | - |
| gerrit-trigger | 6 | 6 | 0 | 0 | - | - | - | - |
| ghprb | 6 | 6 | 0 | 0 | - | - | - | - |
| gibbon | 1 | 1 | 0 | 1 | linux/windows |  |  | python/CVE-2024-24725/linux/vuls.py |
| gift-voucher | 1 | 1 | 0 | 0 | - | - | - | - |
| git | 16 | 16 | 0 | 0 | - | - | - | - |
| Git arbitrary file write   , this only for linux or macos. | 0 | 0 | 0 | 1 | linux | cli_version |  | python/CVE-2025-48384/linux/vuls.py |
| gitblit | 2 | 2 | 0 | 0 | - | - | - | - |
| gitbucket | 1 | 1 | 0 | 0 | - | - | - | - |
| git-changelog | 2 | 2 | 0 | 0 | - | - | - | - |
| git-client | 5 | 5 | 0 | 0 | - | - | - | - |
| Gitea | 5 | 5 | 0 | 1 | linux/windows | cli_version, wmic_cim |  | python/CVE-2026-60004/linux/vuls.py |
| github | 5 | 5 | 0 | 0 | - | - | - | - |
| github-branch-source | 4 | 4 | 0 | 0 | - | - | - | - |
| github.com | 1 | 1 | 0 | 0 | - | - | - | - |
| github-coverage-reporter | 1 | 1 | 0 | 0 | - | - | - | - |
| Github Git | 2 | 2 | 0 | 0 | - | - | - | - |
| github-oauth | 3 | 3 | 0 | 0 | - | - | - | - |
| github-pr-coverage-status | 1 | 1 | 0 | 0 | - | - | - | - |
| GitLab | 16 | 16 | 0 | 1 | linux | host_file | VERSION | python/CVE-2026-97229/linux/vuls.py |
| gitlab-branch-source | 3 | 3 | 0 | 0 | - | - | - | - |
| GitLab Community Edition 和 Enterprise Edition | 1 | 1 | 0 | 0 | - | - | - | - |
| Gitlab Grilo | 1 | 1 | 0 | 0 | - | - | - | - |
| gitlab-hook | 2 | 2 | 0 | 0 | - | - | - | - |
| gitlab-logo | 1 | 1 | 0 | 0 | - | - | - | - |
| gitlab-oauth | 6 | 6 | 0 | 0 | - | - | - | - |
| GitLab path traversal arbitrary file read | 0 | 0 | 0 | 1 | linux | proc_cmdline_cwd | VERSION | python/CVE-2026-85706/linux/vuls.py |
| gitlab-plugin | 6 | 6 | 0 | 0 | - | - | - | - |
| GitLab SSRF | 0 | 0 | 0 | 2 | linux | proc_cmdline_cwd | VERSION | python/CVE-2021-22175/linux/vuls.py |
| Git Lfs | 1 | 1 | 0 | 0 | - | - | - | - |
| git-parameter | 5 | 5 | 0 | 0 | - | - | - | - |
| git-scm | 1 | 1 | 0 | 0 | - | - | - | - |
| git-server | 2 | 2 | 0 | 0 | - | - | - | - |
| give | 2 | 2 | 0 | 0 | - | - | - | - |
| glazedlists | 1 | 1 | 0 | 0 | - | - | - | - |
| global-build-stats | 3 | 3 | 0 | 0 | - | - | - | - |
| globalpomutils | 1 | 1 | 0 | 0 | - | - | - | - |
| global-post-script | 1 | 1 | 0 | 0 | - | - | - | - |
| global-variable-string-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| GLPI | 2 | 2 | 0 | 1 | linux/windows | wmic_cim |  | python/CVE-2022-35914/linux/vuls.py |
| gn-services | 1 | 1 | 0 | 0 | - | - | - | - |
| gnu | 8 | 8 | 0 | 0 | - | - | - | - |
| GNU InetUtils | 1 | 1 | 0 | 0 | - | - | - | - |
| GNU InetUtils Telnetd remote auth bypass | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-24061/linux/vuls.py |
| Go | 1 | 1 | 0 | 0 | - | - | - | - |
| goanywhere_managed_file_transfer | 1 | 1 | 0 | 0 | - | - | - | - |
| goanywhere_managed_file_transfer cli | 0 | 0 | 0 | 1 | linux/windows | jar_maps_fd | MANIFEST_VERSION_PAETTEN, MAVEN_VERSION_PAETTEN | python/CVE-2024-0204/linux/vuls.py |
| GoAnywhere MFT | 1 | 1 | 0 | 0 | - | - | - | - |
| gobblin-core | 2 | 2 | 0 | 0 | - | - | - | - |
| Gogs | 6 | 6 | 0 | 2 | linux/windows | cli_version, docker, proc_cmdline_cwd, wmic_cim |  | python/CVE-2025-8110/linux/vuls.py |
| gogs-webhook | 4 | 4 | 0 | 0 | - | - | - | - |
| Golang Runtime | 0 | 0 | 0 | 1 | linux/windows |  |  | python/CVE-2025-68121/linux/vuls.py |
| Google Chromium | 1 | 1 | 0 | 0 | - | - | - | - |
| google-cloud-backup | 2 | 2 | 0 | 0 | - | - | - | - |
| google-compute-engine | 5 | 5 | 0 | 0 | - | - | - | - |
| Google Golang | 1 | 1 | 0 | 0 | - | - | - | - |
| google-kubernetes-engine | 3 | 3 | 0 | 0 | - | - | - | - |
| google-login | 5 | 5 | 0 | 0 | - | - | - | - |
| google-oauth-client | 2 | 2 | 0 | 0 | - | - | - | - |
| google-oauth-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| google-play-android-publisher | 1 | 1 | 0 | 0 | - | - | - | - |
| goomph | 1 | 1 | 0 | 0 | - | - | - | - |
| gradio | 18 | 18 | 0 | 0 | - | - | - | - |
| gradio absolute path traversal   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-28414/linux/vuls.py |
| gradio absolute path traversal   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-28414/windows/vuls.py |
| gradio component arbitrary file leak   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-47868/linux/vuls.py |
| gradio component arbitrary file leak   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-47868/windows/vuls.py |
| gradio CORS null origin validation   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-47165/linux/vuls.py |
| gradio CORS null origin validation   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-47165/windows/vuls.py |
| gradio CORS origin validation bypass   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-47084/linux/vuls.py |
| gradio CORS origin validation bypass   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-47084/windows/vuls.py |
| gradio csv formula injection   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2022-24770/linux/vuls.py |
| gradio csv formula injection   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2022-24770/windows/vuls.py |
| gradio file access restriction bypass   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2023-34239/linux/vuls.py |
| gradio file access restriction bypass   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2023-34239/windows/vuls.py |
| gradio file ACL path case bypass   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2025-23042/linux/vuls.py |
| gradio file ACL path case bypass   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2025-23042/windows/vuls.py |
| gradio file component arbitrary file read   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-51751/linux/vuls.py |
| gradio file component arbitrary file read   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-51751/windows/vuls.py |
| gradio file route path traversal   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2023-51449/linux/vuls.py |
| gradio file route path traversal   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2023-51449/windows/vuls.py |
| gradio flagging arbitrary file copy DoS   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2025-48889/linux/vuls.py |
| gradio flagging arbitrary file copy DoS   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2025-48889/windows/vuls.py |
| gradio gr.load proxy_url SSRF   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-28416/linux/vuls.py |
| gradio gr.load proxy_url SSRF   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-28416/windows/vuls.py |
| gradio OAuth flow open redirect   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-28415/linux/vuls.py |
| gradio OAuth flow open redirect   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-28415/windows/vuls.py |
| gradio queue join SSRF   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-47167/linux/vuls.py |
| gradio queue join SSRF   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-47167/windows/vuls.py |
| gradio root url race condition   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-47870/linux/vuls.py |
| gradio root url race condition   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-47870/windows/vuls.py |
| gradio share insecure communication   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-47871/linux/vuls.py |
| gradio share insecure communication   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-47871/windows/vuls.py |
| gradio share link hard-coded credentials   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2023-25823/linux/vuls.py |
| gradio share link hard-coded credentials   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2023-25823/windows/vuls.py |
| gradio unrestricted file path read   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2021-43831/linux/vuls.py |
| gradio unrestricted file path read   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2021-43831/windows/vuls.py |
| gradio upload file cross-site ing   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-47872/linux/vuls.py |
| gradio upload file cross-site ing   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-47872/windows/vuls.py |
| gradle | 1 | 1 | 0 | 0 | - | - | - | - |
| gradle-core | 2 | 2 | 0 | 0 | - | - | - | - |
| gradle-enterprise-maven-extension | 1 | 1 | 0 | 0 | - | - | - | - |
| gradle-vagrant-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| grafana | 9 | 9 | 0 | 1 | linux/windows |  |  | python/CVE-2025-4123/linux/vuls.py |
| grails-core | 1 | 1 | 0 | 0 | - | - | - | - |
| grails-databinding | 2 | 2 | 0 | 0 | - | - | - | - |
| granite-core | 1 | 1 | 0 | 0 | - | - | - | - |
| granite-server-core | 1 | 1 | 0 | 0 | - | - | - | - |
| graphhopper-nav | 1 | 1 | 0 | 0 | - | - | - | - |
| graphhopper-web-bundle | 1 | 1 | 0 | 0 | - | - | - | - |
| graphql-java | 3 | 3 | 0 | 0 | - | - | - | - |
| gravitee-api-management | 2 | 2 | 0 | 0 | - | - | - | - |
| graylog2-server | 11 | 11 | 0 | 0 | - | - | - | - |
| graylog-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| groovy | 3 | 3 | 0 | 0 | - | - | - | - |
| groovy-postbuild | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Groovy provides | 1 | 1 | 0 | 0 | - | - | - | - |
| grpc-netty-shaded | 1 | 1 | 0 | 0 | - | - | - | - |
| grpc-protobuf | 3 | 3 | 0 | 0 | - | - | - | - |
| gs-app | 1 | 1 | 0 | 0 | - | - | - | - |
| gs-db2 | 1 | 1 | 0 | 0 | - | - | - | - |
| gs-gwc | 1 | 1 | 0 | 0 | - | - | - | - |
| gs-gwc-rest | 1 | 1 | 0 | 0 | - | - | - | - |
| gs-main | 5 | 5 | 0 | 0 | - | - | - | - |
| gs-mapml | 1 | 1 | 0 | 0 | - | - | - | - |
| gson | 1 | 1 | 0 | 0 | - | - | - | - |
| gsp-graphql-core_2.13 | 1 | 1 | 0 | 0 | - | - | - | - |
| gs-restconfig | 2 | 2 | 0 | 0 | - | - | - | - |
| gs-web-app | 10 | 10 | 0 | 0 | - | - | - | - |
| gs-wfs | 1 | 1 | 0 | 0 | - | - | - | - |
| gs-wms | 2 | 2 | 0 | 0 | - | - | - | - |
| gs-wps-core | 1 | 1 | 0 | 0 | - | - | - | - |
| gt-jdbc | 1 | 1 | 0 | 0 | - | - | - | - |
| guacamole-common | 2 | 2 | 0 | 0 | - | - | - | - |
| guava | 3 | 3 | 0 | 0 | - | - | - | - |
| gwt | 1 | 1 | 0 | 0 | - | - | - | - |
| gwtupload | 1 | 1 | 0 | 0 | - | - | - | - |
| h2 | 3 | 3 | 0 | 0 | - | - | - | - |
| H2database | 1 | 1 | 0 | 0 | - | - | - | - |
| h2o | 2 | 2 | 0 | 0 | - | - | - | - |
| h2o-core | 15 | 15 | 0 | 1 | linux/windows | cli_version, jar_maps_fd |  | python/CVE-2025-6507/linux/vuls.py |
| h2o-ext-xgboost | 1 | 1 | 0 | 0 | - | - | - | - |
| h3 | 1 | 1 | 0 | 1 | linux/windows | npm |  | python/CVE-2026-33128/linux/vuls.py |
| Apache Haddop | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Hadoop | 6 | 5 | 1 | 0 | - | - | - | - |
| hadoop-client | 5 | 5 | 0 | 0 | - | - | - | - |
| hadoop-common | 9 | 9 | 0 | 0 | - | - | - | - |
| hadoop-hdfs-native-client | 1 | 1 | 0 | 0 | - | - | - | - |
| hadoop-main | 12 | 12 | 0 | 0 | - | - | - | - |
| hadoop-ozone-ozone-manager | 1 | 1 | 0 | 0 | - | - | - | - |
| hadoop-yarn-project | 1 | 1 | 0 | 0 | - | - | - | - |
| hadoop-yarn-server-nodemanager | 1 | 1 | 0 | 0 | - | - | - | - |
| hal-console | 1 | 1 | 0 | 0 | - | - | - | - |
| hama-core | 1 | 1 | 0 | 0 | - | - | - | - |
| handlebars | 1 | 1 | 0 | 0 | - | - | - | - |
| handlebars.js | 1 | 1 | 0 | 0 | - | - | - | - |
| hapi-fhir-base | 1 | 1 | 0 | 0 | - | - | - | - |
| hapi-fhir-jpaserver-base | 1 | 1 | 0 | 0 | - | - | - | - |
| HAProxy | 1 | 1 | 0 | 0 | - | - | - | - |
| Harbor | 10 | 10 | 0 | 0 | - | - | - | - |
| harvest | 2 | 2 | 0 | 0 | - | - | - | - |
| HashiCorp Consul | 1 | 0 | 1 | 0 | - | - | - | - |
| hashicorp-vault-plugin | 6 | 6 | 0 | 0 | - | - | - | - |
| hawkbit-autoconfigure | 1 | 1 | 0 | 0 | - | - | - | - |
| hawkbit-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| hawtio-core | 1 | 1 | 0 | 0 | - | - | - | - |
| hawtjni-runtime | 1 | 1 | 0 | 0 | - | - | - | - |
| hazelcast | 6 | 6 | 0 | 0 | - | - | - | - |
| hazelcast-jet | 1 | 1 | 0 | 0 | - | - | - | - |
| hbase | 2 | 2 | 0 | 0 | - | - | - | - |
| hbase-thrift | 1 | 1 | 0 | 0 | - | - | - | - |
| helix | 2 | 2 | 0 | 0 | - | - | - | - |
| helix-core | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Heron | 1 | 1 | 0 | 0 | - | - | - | - |
| heron-simulator | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache HertzBeat | 1 | 1 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2024-42323/linux/vuls.py |
| hessian | 2 | 2 | 0 | 0 | - | - | - | - |
| HFS | 0 | 0 | 0 | 2 | linux/windows | proc_cmdline_cwd | package.json | python/CVE-2014-6287/linux/vuls.py |
| hg-pd-core | 1 | 1 | 0 | 0 | - | - | - | - |
| hibernate-core | 3 | 3 | 0 | 0 | - | - | - | - |
| hibernate-reactive-core | 1 | 1 | 0 | 0 | - | - | - | - |
| hibernate-validator | 6 | 6 | 0 | 0 | - | - | - | - |
| hidden-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| hipchat | 2 | 2 | 0 | 0 | - | - | - | - |
| hippo4j-all | 2 | 2 | 0 | 0 | - | - | - | - |
| hippo4j-core | 2 | 2 | 0 | 0 | - | - | - | - |
| hive | 10 | 10 | 0 | 0 | - | - | - | - |
| hive-common | 1 | 1 | 0 | 0 | - | - | - | - |
| hive-exec | 3 | 3 | 0 | 0 | - | - | - | - |
| hive-jdbc | 3 | 3 | 0 | 0 | - | - | - | - |
| hive-llap-common | 1 | 1 | 0 | 0 | - | - | - | - |
| hive-service | 1 | 1 | 0 | 0 | - | - | - | - |
| hjson | 2 | 2 | 0 | 0 | - | - | - | - |
| hockeyapp | 1 | 1 | 0 | 0 | - | - | - | - |
| hollow | 1 | 1 | 0 | 0 | - | - | - | - |
| hono-core | 1 | 1 | 0 | 0 | - | - | - | - |
| hop | 1 | 1 | 0 | 0 | - | - | - | - |
| hornetq-core-client | 1 | 1 | 0 | 0 | - | - | - | - |
| hornetq-rest | 1 | 1 | 0 | 0 | - | - | - | - |
| hp-application-automation-tools-plugin | 4 | 4 | 0 | 0 | - | - | - | - |
| hpe-network-virtualization | 1 | 1 | 0 | 0 | - | - | - | - |
| hp-quality-center | 1 | 1 | 0 | 0 | - | - | - | - |
| hsweb-commons | 2 | 2 | 0 | 0 | - | - | - | - |
| html5-video-player | 1 | 1 | 0 | 0 | - | - | - | - |
| htmlcleaner | 1 | 1 | 0 | 0 | - | - | - | - |
| htmlpublisher | 7 | 7 | 0 | 0 | - | - | - | - |
| htmlresource | 1 | 1 | 0 | 0 | - | - | - | - |
| htmlunit | 4 | 4 | 0 | 0 | - | - | - | - |
| htsjdk | 1 | 1 | 0 | 0 | - | - | - | - |
| http2-common | 2 | 2 | 0 | 0 | - | - | - | - |
| http2-hpack | 1 | 1 | 0 | 0 | - | - | - | - |
| http4k-format-xml | 1 | 1 | 0 | 0 | - | - | - | - |
| http4s-blaze-server_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| http4s-client_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| http4s-core | 2 | 2 | 0 | 0 | - | - | - | - |
| http4s-ember-core_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| http4s-server_2.10 | 1 | 1 | 0 | 0 | - | - | - | - |
| http4s-server_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| http-cache-semantics | 1 | 1 | 0 | 0 | - | - | - | - |
| httpclient | 6 | 6 | 0 | 0 | - | - | - | - |
| httpclient5 | 2 | 2 | 0 | 0 | - | - | - | - |
| Apache HTTPd | 3 | 3 | 0 | 0 | - | - | - | - |
| http_request | 2 | 2 | 0 | 0 | - | - | - | - |
| Apache HTTP Server | 10 | 10 | 0 | 1 | linux |  |  | python/CVE-2024-38475/linux/vuls.py |
| Apache HTTP Server   for Windows | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2024-38475/windows/vuls.py |
| hudson-core | 1 | 1 | 0 | 0 | - | - | - | - |
| hugegraph | 1 | 1 | 0 | 0 | - | - | - | - |
| hugegraph-api | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache HugeGraph Gremlin API RCE | 0 | 0 | 0 | 1 | linux | jar_maps_fd |  | python/CVE-2024-27348/linux/vuls.py |
| Apache HugeGraph Gremlin API RCE  (Windows) | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2024-27348/windows/vuls.py |
| hugegraph-hubble | 1 | 1 | 0 | 0 | - | - | - | - |
| hupa-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| hutool-all | 3 | 3 | 0 | 0 | - | - | - | - |
| hutool-core | 8 | 8 | 0 | 0 | - | - | - | - |
| hutool-extra | 1 | 1 | 0 | 0 | - | - | - | - |
| hutool-http | 1 | 1 | 0 | 0 | - | - | - | - |
| hutool-json | 3 | 3 | 0 | 0 | - | - | - | - |
| hyavijava | 1 | 1 | 0 | 0 | - | - | - | - |
| hyper-commons | 1 | 1 | 0 | 0 | - | - | - | - |
| ibm-application-security | 1 | 1 | 0 | 0 | - | - | - | - |
| ibm-cloud-devops | 1 | 1 | 0 | 0 | - | - | - | - |
| IBM DB2 | 2 | 2 | 0 | 0 | - | - | - | - |
| IBM WebSphere | 2 | 2 | 0 | 0 | - | - | - | - |
| IBM WebSphere Application Server | 5 | 5 | 0 | 0 | - | - | - | - |
| icefrog-all | 1 | 1 | 0 | 0 | - | - | - | - |
| icescrum | 4 | 4 | 0 | 0 | - | - | - | - |
| identity-oauth-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| ifttt-build-notifier | 1 | 1 | 0 | 0 | - | - | - | - |
| ignite-core | 6 | 6 | 0 | 0 | - | - | - | - |
| image-gallery | 1 | 1 | 0 | 0 | - | - | - | - |
| imageio-metadata | 1 | 1 | 0 | 0 | - | - | - | - |
| ImageMagick | 2 | 2 | 0 | 0 | - | - | - | - |
| image-tag-parameter | 2 | 2 | 0 | 0 | - | - | - | - |
| implied-labels | 1 | 1 | 0 | 0 | - | - | - | - |
| inbox | 1 | 1 | 0 | 0 | - | - | - | - |
| incapptic-connect-uploader | 1 | 1 | 0 | 0 | - | - | - | - |
| inedo-buildmaster | 1 | 1 | 0 | 0 | - | - | - | - |
| inedo-proget | 3 | 3 | 0 | 0 | - | - | - | - |
| infinispan-cachestore-jdbc | 1 | 1 | 0 | 0 | - | - | - | - |
| infinispan-cli-client | 1 | 1 | 0 | 0 | - | - | - | - |
| infinispan-core | 5 | 5 | 0 | 0 | - | - | - | - |
| infinispan-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| infinispan-query | 1 | 1 | 0 | 0 | - | - | - | - |
| infinispan-server-core | 1 | 1 | 0 | 0 | - | - | - | - |
| infinispan-server-rest | 2 | 2 | 0 | 0 | - | - | - | - |
| inflectra-spira-integration | 2 | 2 | 0 | 0 | - | - | - | - |
| influxdb | 1 | 1 | 0 | 0 | - | - | - | - |
| ini4j | 1 | 1 | 0 | 0 | - | - | - | - |
| inlong | 6 | 6 | 0 | 0 | - | - | - | - |
| inlong-manager | 2 | 2 | 0 | 0 | - | - | - | - |
| instant-messaging | 1 | 1 | 0 | 0 | - | - | - | - |
| inventorygui | 3 | 3 | 0 | 0 | - | - | - | - |
| io_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| ion-java | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache IoTDB | 2 | 2 | 0 | 0 | - | - | - | - |
| iotdb-confignode | 1 | 1 | 0 | 0 | - | - | - | - |
| iotdb-core | 4 | 4 | 0 | 0 | - | - | - | - |
| iotdb-grafana-connector | 2 | 2 | 0 | 0 | - | - | - | - |
| iotdb-jdbc | 1 | 1 | 0 | 0 | - | - | - | - |
| iotdb-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| ircbot | 1 | 1 | 0 | 0 | - | - | - | - |
| ironjacamar-jdbc | 1 | 1 | 0 | 0 | - | - | - | - |
| isis-core | 2 | 2 | 0 | 0 | - | - | - | - |
| Issabel Framework | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2026-89026/linux/vuls.py |
| itext7-core | 4 | 4 | 0 | 0 | - | - | - | - |
| itextpdf | 1 | 1 | 0 | 0 | - | - | - | - |
| itext-rups | 1 | 1 | 0 | 0 | - | - | - | - |
| ivy | 4 | 4 | 0 | 0 | - | - | - | - |
| jabber | 1 | 1 | 0 | 0 | - | - | - | - |
| jabber-server-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| jackrabbit | 2 | 2 | 0 | 0 | - | - | - | - |
| jackrabbit-core | 3 | 3 | 0 | 0 | - | - | - | - |
| jackrabbit-webdav | 1 | 1 | 0 | 0 | - | - | - | - |
| Jackson | 1 | 1 | 0 | 0 | - | - | - | - |
| jackson-core | 3 | 3 | 0 | 0 | - | - | - | - |
| jackson-databind | 76 | 76 | 0 | 1 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2026-77310/linux/vuls.py |
| jackson-dataformat-cbor | 1 | 1 | 0 | 0 | - | - | - | - |
| jackson-dataformat-toml | 1 | 1 | 0 | 0 | - | - | - | - |
| jackson-dataformat-xml | 2 | 2 | 0 | 0 | - | - | - | - |
| jackson-datatype-jsr310 | 1 | 1 | 0 | 0 | - | - | - | - |
| jackson-mapper-asl | 2 | 2 | 0 | 0 | - | - | - | - |
| jacoco | 1 | 1 | 0 | 0 | - | - | - | - |
| jadx-core | 1 | 1 | 0 | 0 | - | - | - | - |
| jadx-plugins-api | 1 | 1 | 0 | 0 | - | - | - | - |
| jakarta.faces | 1 | 1 | 0 | 0 | - | - | - | - |
| jakarta.mail | 1 | 1 | 0 | 0 | - | - | - | - |
| james-project | 1 | 1 | 0 | 0 | - | - | - | - |
| james-server | 11 | 11 | 0 | 0 | - | - | - | - |
| james-server-jmap-draft | 1 | 1 | 0 | 0 | - | - | - | - |
| jamon | 1 | 1 | 0 | 0 | - | - | - | - |
| janino-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| jans-config-api-server | 1 | 1 | 0 | 0 | - | - | - | - |
| japex | 1 | 1 | 0 | 0 | - | - | - | - |
| jasperreports | 1 | 1 | 0 | 0 | - | - | - | - |
| jasypt | 1 | 1 | 0 | 0 | - | - | - | - |
| java | 8 | 8 | 0 | 0 | - | - | - | - |
| java-chassis | 1 | 1 | 0 | 0 | - | - | - | - |
| javaez | 1 | 1 | 0 | 0 | - | - | - | - |
| javafx-media | 1 | 1 | 0 | 0 | - | - | - | - |
| javamelody-core | 4 | 4 | 0 | 0 | - | - | - | - |
| java-merge-sort | 1 | 1 | 0 | 0 | - | - | - | - |
| java-websocket | 1 | 1 | 0 | 0 | - | - | - | - |
| javax.faces | 2 | 2 | 0 | 0 | - | - | - | - |
| javax-mail-extension | 1 | 1 | 0 | 0 | - | - | - | - |
| java-xmlbuilder | 1 | 1 | 0 | 0 | - | - | - | - |
| jawn-parser_0.25 | 1 | 1 | 0 | 0 | - | - | - | - |
| jbcrypt | 1 | 1 | 0 | 0 | - | - | - | - |
| jberet-core | 1 | 1 | 0 | 0 | - | - | - | - |
| JBoss | 3 | 2 | 1 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2010-0738/linux/vuls.py |
| jboss-as-server | 1 | 1 | 0 | 0 | - | - | - | - |
| jboss-ejb-client | 2 | 2 | 0 | 0 | - | - | - | - |
| jboss-fuse | 1 | 1 | 0 | 0 | - | - | - | - |
| JBoss JMX-Console | 1 | 1 | 0 | 0 | - | - | - | - |
| jboss-remoting | 1 | 1 | 0 | 0 | - | - | - | - |
| JBoss Seam2 | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2010-1871/linux/vuls.py |
| jbossws-common | 1 | 1 | 0 | 0 | - | - | - | - |
| jbpmmigration | 1 | 1 | 0 | 0 | - | - | - | - |
| jclouds-jenkins | 2 | 2 | 0 | 0 | - | - | - | - |
| jdepend | 1 | 1 | 0 | 0 | - | - | - | - |
| jdk_parameter_plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| jdom | 1 | 1 | 0 | 0 | - | - | - | - |
| jeecg_boot | 3 | 3 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2024-48307/linux/vuls.py |
| jeecg-boot-base | 7 | 7 | 0 | 0 | - | - | - | - |
| jeecg-boot-base-core | 2 | 2 | 0 | 0 | - | - | - | - |
| jeecg-boot-common | 6 | 6 | 0 | 0 | - | - | - | - |
| jeecg-boot-parent | 10 | 10 | 0 | 0 | - | - | - | - |
| jeecg-module-system | 4 | 4 | 0 | 0 | - | - | - | - |
| jeecg-p3-biz-chat | 1 | 1 | 0 | 0 | - | - | - | - |
| jena | 4 | 4 | 0 | 0 | - | - | - | - |
| jena-core | 1 | 1 | 0 | 0 | - | - | - | - |
| jena-fuseki | 2 | 2 | 0 | 0 | - | - | - | - |
| jena-sdb | 1 | 1 | 0 | 0 | - | - | - | - |
| Jenkins | 11 | 10 | 1 | 0 | - | - | - | - |
| jenkinsci-appspider-plugin | 4 | 4 | 0 | 0 | - | - | - | - |
| jenkins-cloudformation-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| jenkins-core | 240 | 240 | 0 | 0 | - | - | - | - |
| Jenkins core jar | 0 | 0 | 0 | 1 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2026-70426/linux/vuls.py |
| jenkins-jira-issue-updater | 1 | 1 | 0 | 0 | - | - | - | - |
| jenkins-multijob-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| Jenkins Pipeline: Groovy Plugin | 0 | 0 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2019-1003030/linux/vuls.py |
| jenkins-reviewbot | 2 | 2 | 0 | 0 | - | - | - | - |
| Jenkins Security Plugin | 0 | 0 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2019-1003029/linux/vuls.py |
| Jenkins User Interface (UI) Information Disclosure | 0 | 0 | 0 | 1 | linux/windows | jar_maps_fd, proc_cmdline_cwd | server.xml | python/CVE-2015-5317/linux/vuls.py |
| jenkinswalldisplay | 1 | 1 | 0 | 0 | - | - | - | - |
| JerryScript | 1 | 1 | 0 | 0 | - | - | - | - |
| jersey-client | 1 | 1 | 0 | 0 | - | - | - | - |
| jersey-common | 1 | 1 | 0 | 0 | - | - | - | - |
| jersey-core | 1 | 1 | 0 | 0 | - | - | - | - |
| jervis | 7 | 7 | 0 | 0 | - | - | - | - |
| JetBrains TeamCity | 0 | 0 | 0 | 4 | linux/windows | proc_cmdline_cwd, registry_uninstall |  | python/CVE-2023-42793/linux/vuls.py |
| JetBrains TeamCity Windows | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2026-63077/windows/vuls.py |
| jetspeed | 2 | 2 | 0 | 0 | - | - | - | - |
| jetspeed-commons | 2 | 2 | 0 | 0 | - | - | - | - |
| jettison | 5 | 5 | 0 | 0 | - | - | - | - |
| jetty | 11 | 11 | 0 | 0 | - | - | - | - |
| jetty-deploy | 1 | 1 | 0 | 0 | - | - | - | - |
| jetty-ee10-jaspi | 1 | 1 | 0 | 0 | - | - | - | - |
| jetty-ee10-servlets | 2 | 2 | 0 | 0 | - | - | - | - |
| jetty-http | 5 | 5 | 0 | 0 | - | - | - | - |
| jetty-http2-common | 1 | 1 | 0 | 0 | - | - | - | - |
| jetty-openid | 1 | 1 | 0 | 0 | - | - | - | - |
| jetty-server | 25 | 25 | 0 | 0 | - | - | - | - |
| jetty-servlets | 2 | 2 | 0 | 0 | - | - | - | - |
| jetty-webapp | 3 | 3 | 0 | 0 | - | - | - | - |
| jfinal | 36 | 36 | 0 | 0 | - | - | - | - |
| jflyfox_jfinal | 6 | 6 | 0 | 0 | - | - | - | - |
| JFrog Artifactory improper authentication | 0 | 0 | 0 | 2 | linux |  |  | python/CVE-2026-42018/linux/vuls.py |
| JFrog Artifactory incorrect authorization | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-42016/linux/vuls.py |
| jgroups | 2 | 2 | 0 | 0 | - | - | - | - |
| jianliao | 2 | 2 | 0 | 0 | - | - | - | - |
| jib-core | 1 | 1 | 0 | 0 | - | - | - | - |
| jigomerge | 1 | 1 | 0 | 0 | - | - | - | - |
| jimureport | 1 | 1 | 0 | 1 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/AVE-2026-069874/linux/vuls.py |
| jinjava | 4 | 4 | 0 | 0 | - | - | - | - |
| jira | 4 | 4 | 0 | 0 | - | - | - | - |
| jira-ext | 1 | 1 | 0 | 0 | - | - | - | - |
| jira-macro-default | 1 | 1 | 0 | 0 | - | - | - | - |
| jira-steps | 4 | 4 | 0 | 0 | - | - | - | - |
| jiratestresultreporter | 2 | 2 | 0 | 0 | - | - | - | - |
| jjson | 1 | 1 | 0 | 0 | - | - | - | - |
| jline-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| jmix-localfs | 2 | 2 | 0 | 0 | - | - | - | - |
| jmix-rest | 1 | 1 | 0 | 0 | - | - | - | - |
| jms-messaging | 1 | 1 | 0 | 0 | - | - | - | - |
| jobconfighistory | 7 | 7 | 0 | 0 | - | - | - | - |
| job-dsl | 1 | 1 | 0 | 0 | - | - | - | - |
| jobgenerator | 1 | 1 | 0 | 0 | - | - | - | - |
| job-import-plugin | 4 | 4 | 0 | 0 | - | - | - | - |
| jodd-http | 1 | 1 | 0 | 0 | - | - | - | - |
| jodd-json | 1 | 1 | 0 | 0 | - | - | - | - |
| johnzon-mapper | 1 | 1 | 0 | 0 | - | - | - | - |
| Jolokia | 2 | 2 | 0 | 0 | - | - | - | - |
| jolokia-core | 2 | 2 | 0 | 0 | - | - | - | - |
| jooby | 2 | 2 | 0 | 0 | - | - | - | - |
| jooby-netty | 1 | 1 | 0 | 0 | - | - | - | - |
| jooby-pac4j | 1 | 1 | 0 | 0 | - | - | - | - |
| Joomla | 1 | 0 | 1 | 0 | - | - | - | - |
| joomla! | 1 | 1 | 0 | 0 | - | - | - | - |
| Joomla cms | 0 | 0 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2025-25226/linux/vuls.py |
| jopendocument | 1 | 1 | 0 | 0 | - | - | - | - |
| jopenid | 1 | 1 | 0 | 0 | - | - | - | - |
| jose4j | 3 | 3 | 0 | 0 | - | - | - | - |
| jox | 1 | 1 | 0 | 0 | - | - | - | - |
| jpawebapi-jpawebapi | 1 | 1 | 0 | 0 | - | - | - | - |
| jquery | 8 | 8 | 0 | 0 | - | - | - | - |
| jquery-ui | 7 | 7 | 0 | 0 | - | - | - | - |
| jruby | 2 | 2 | 0 | 0 | - | - | - | - |
| jruby-core | 1 | 1 | 0 | 0 | - | - | - | - |
| jruby-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| jruby-stdlib | 7 | 7 | 0 | 0 | - | - | - | - |
| jsch | 1 | 1 | 0 | 0 | - | - | - | - |
| jsf-api | 1 | 1 | 0 | 0 | - | - | - | - |
| jsf-module-project | 1 | 1 | 0 | 0 | - | - | - | - |
| jsftemplating | 2 | 2 | 0 | 0 | - | - | - | - |
| jsgames | 1 | 1 | 0 | 0 | - | - | - | - |
| json | 3 | 3 | 0 | 0 | - | - | - | - |
| jsonij | 1 | 1 | 0 | 0 | - | - | - | - |
| json-io | 1 | 1 | 0 | 0 | - | - | - | - |
| json-lib | 1 | 1 | 0 | 0 | - | - | - | - |
| json-path | 1 | 1 | 0 | 0 | - | - | - | - |
| json-pointer | 1 | 1 | 0 | 0 | - | - | - | - |
| jsonrpc4j | 1 | 1 | 0 | 0 | - | - | - | - |
| json-sanitizer | 3 | 3 | 0 | 0 | - | - | - | - |
| jsonschema2pojo-core | 1 | 1 | 0 | 0 | - | - | - | - |
| json-smart | 4 | 4 | 0 | 0 | - | - | - | - |
| jsonutil | 1 | 1 | 0 | 0 | - | - | - | - |
| jsonwebtoken | 1 | 1 | 0 | 0 | - | - | - | - |
| jsoup | 3 | 3 | 0 | 0 | - | - | - | - |
| jsp-api | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache JSPWiki | 1 | 1 | 0 | 0 | - | - | - | - |
| jspwiki-main | 17 | 17 | 0 | 0 | - | - | - | - |
| jspwiki-war | 6 | 6 | 0 | 0 | - | - | - | - |
| js-support-ticket | 1 | 1 | 0 | 0 | - | - | - | - |
| jstachio | 1 | 1 | 0 | 0 | - | - | - | - |
| jte | 1 | 1 | 0 | 0 | - | - | - | - |
| juddi-client | 2 | 2 | 0 | 0 | - | - | - | - |
| juddi-core | 1 | 1 | 0 | 0 | - | - | - | - |
| juju | 1 | 1 | 0 | 1 | linux/windows |  |  | python/CVE-2026-4370/linux/vuls.py |
| Jumpserver | 2 | 2 | 0 | 2 | linux |  |  | python/CVE-2024-29201/linux/vuls.py |
| junit | 6 | 6 | 0 | 0 | - | - | - | - |
| junit-platform-reporting | 1 | 1 | 0 | 0 | - | - | - | - |
| junit-xml-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| junrar | 4 | 4 | 0 | 0 | - | - | - | - |
| jupiter-rpc | 1 | 1 | 0 | 0 | - | - | - | - |
| jupyterlab | 5 | 5 | 0 | 0 | - | - | - | - |
| jupyterlab & notebook auth token exposure   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-22421/linux/vuls.py |
| jupyterlab & notebook auth token exposure   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-22421/windows/vuls.py |
| jupyterlab & notebook commandlinker click XSS   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-42557/linux/vuls.py |
| jupyterlab & notebook commandlinker click XSS   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-42557/windows/vuls.py |
| jupyterlab & notebook markdown DOM clobbering XSS   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-43805/linux/vuls.py |
| jupyterlab & notebook markdown DOM clobbering XSS   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-43805/windows/vuls.py |
| jupyterlab & notebook markdown preview XSS   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-22420/linux/vuls.py |
| jupyterlab & notebook markdown preview XSS   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-22420/windows/vuls.py |
| jupyterlab extension allowlist bypass   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-42266/linux/vuls.py |
| jupyterlab extension allowlist bypass   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-42266/windows/vuls.py |
| Jupyter Notebook | 1 | 0 | 1 | 0 | - | - | - | - |
| jwt-scala | 1 | 1 | 0 | 0 | - | - | - | - |
| jx-resources | 2 | 2 | 0 | 0 | - | - | - | - |
| jyaml | 1 | 1 | 0 | 0 | - | - | - | - |
| jython | 1 | 1 | 0 | 0 | - | - | - | - |
| jython-standalone | 1 | 1 | 0 | 0 | - | - | - | - |
| kafka | 5 | 5 | 0 | 0 | - | - | - | - |
| kafka_2.10 | 2 | 2 | 0 | 0 | - | - | - | - |
| kafka_2.11 | 1 | 1 | 0 | 0 | - | - | - | - |
| kafka-clients | 7 | 7 | 0 | 0 | - | - | - | - |
| kafka-metadata | 1 | 1 | 0 | 0 | - | - | - | - |
| kafka-ui | 1 | 1 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2023-52251/linux/vuls.py |
| kairosdb | 1 | 1 | 0 | 0 | - | - | - | - |
| kaml | 2 | 2 | 0 | 0 | - | - | - | - |
| kanboard | 1 | 1 | 0 | 0 | - | - | - | - |
| kaptcha | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Karaf | 1 | 1 | 0 | 0 | - | - | - | - |
| katalon | 4 | 4 | 0 | 0 | - | - | - | - |
| kernel | 0 | 0 | 0 | 2 | linux |  |  | python/CVE-2022-47939/linux/vuls.py |
| kernel   (rhel) | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-64561/linux/vuls.py |
| kestra | 2 | 2 | 0 | 2 | linux/windows | jar_maps_fd, proc_cmdline_cwd | server.xml | python/CVE-2026-49869/linux/vuls.py |
| keycloak | 2 | 2 | 0 | 0 | - | - | - | - |
| keycloak-account-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-adapter-core | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-authz-client | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-broker-saml | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-common | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-core | 48 | 48 | 0 | 0 | - | - | - | - |
| keycloak-js-admin-client | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-ldap-federation | 4 | 4 | 0 | 0 | - | - | - | - |
| keycloak-model-infinispan | 2 | 2 | 0 | 0 | - | - | - | - |
| keycloak-model-jpa | 2 | 2 | 0 | 0 | - | - | - | - |
| keycloak-model-storage-services | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-oidc-client-adapter-pom | 1 | 1 | 0 | 0 | - | - | - | - |
| keycloak-parent | 25 | 25 | 0 | 0 | - | - | - | - |
| keycloak-quarkus-dist | 2 | 2 | 0 | 0 | - | - | - | - |
| keycloak-quarkus-server | 9 | 9 | 0 | 0 | - | - | - | - |
| keycloak-saml-adapter-core | 3 | 3 | 0 | 0 | - | - | - | - |
| keycloak-saml-core | 3 | 3 | 0 | 0 | - | - | - | - |
| keycloak-server-spi-private | 4 | 4 | 0 | 0 | - | - | - | - |
| keycloak-services | 74 | 74 | 0 | 0 | - | - | - | - |
| Kibana | 5 | 4 | 1 | 0 | - | - | - | - |
| kie-server-common | 1 | 1 | 0 | 0 | - | - | - | - |
| Kingbase | 2 | 2 | 0 | 0 | - | - | - | - |
| Kingsoft WPS | 1 | 1 | 0 | 0 | - | - | - | - |
| kiuwanjenkinsplugin | 1 | 1 | 0 | 0 | - | - | - | - |
| kkFileView | 1 | 1 | 0 | 0 | - | - | - | - |
| klaros-testmanagement | 1 | 1 | 0 | 0 | - | - | - | - |
| klocwork | 1 | 1 | 0 | 0 | - | - | - | - |
| kmap-jenkins | 3 | 3 | 0 | 0 | - | - | - | - |
| knowns | 1 | 1 | 0 | 1 | linux/windows | cli_version, npm | 检查package.json中的knowns依赖版本 | python/CVE-2026-88899/linux/vuls.py |
| koji | 2 | 2 | 0 | 0 | - | - | - | - |
| Kong Admin Rest API | 1 | 0 | 1 | 0 | - | - | - | - |
| kotlin-stdlib | 2 | 2 | 0 | 0 | - | - | - | - |
| kroxylicious-runtime | 1 | 1 | 0 | 0 | - | - | - | - |
| kryptowire | 1 | 1 | 0 | 0 | - | - | - | - |
| ktlint-core | 1 | 1 | 0 | 0 | - | - | - | - |
| ktor | 2 | 2 | 0 | 0 | - | - | - | - |
| ktor-client-cio | 1 | 1 | 0 | 0 | - | - | - | - |
| ktor-client-core | 1 | 1 | 0 | 0 | - | - | - | - |
| ktor-client-core-jvm | 1 | 1 | 0 | 0 | - | - | - | - |
| kubeadm | 1 | 1 | 0 | 0 | - | - | - | - |
| kubectl | 1 | 1 | 0 | 0 | - | - | - | - |
| Kubeflow | 1 | 1 | 0 | 0 | - | - | - | - |
| Kubelet | 2 | 1 | 1 | 0 | - | - | - | - |
| kubelet seccomp | 1 | 1 | 0 | 0 | - | - | - | - |
| kubernetes | 14 | 13 | 1 | 0 | - | - | - | - |
| kubernetes-cd | 4 | 4 | 0 | 0 | - | - | - | - |
| kubernetes-ci | 4 | 4 | 0 | 0 | - | - | - | - |
| kubernetes-cli | 1 | 1 | 0 | 0 | - | - | - | - |
| kubernetes-client | 2 | 2 | 0 | 0 | - | - | - | - |
| kubernetes-credentials-provider | 1 | 1 | 0 | 0 | - | - | - | - |
| kubernetes ingress nginx controller | 1 | 1 | 0 | 0 | - | - | - | - |
| kubernetes-pipeline-arquillian-steps | 1 | 1 | 0 | 0 | - | - | - | - |
| kubernetes-pipeline-steps | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Kvrocks | 1 | 1 | 0 | 1 | linux | cli_version, dpkg |  | python/CVE-2026-46752/linux/vuls.py |
| kwik | 2 | 2 | 0 | 0 | - | - | - | - |
| kylin | 16 | 16 | 0 | 0 | - | - | - | - |
| kylin-common-server | 1 | 1 | 0 | 0 | - | - | - | - |
| kylin-core-common | 1 | 1 | 0 | 0 | - | - | - | - |
| kylin-server-base | 2 | 2 | 0 | 0 | - | - | - | - |
| kyuubi-server_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| labmanager | 4 | 4 | 0 | 0 | - | - | - | - |
| lambdatest-automation | 2 | 2 | 0 | 0 | - | - | - | - |
| lamp-core | 1 | 1 | 0 | 0 | - | - | - | - |
| LangChain | 8 | 8 | 0 | 7 | linux/windows | pip |  | python/CVE-2025-65106/linux/vuls.py |
| langchain4j-mariadb | 1 | 1 | 0 | 0 | - | - | - | - |
| langflow | 28 | 28 | 0 | 2 | linux/windows | pip, proc_cmdline_cwd |  | python/CVE-2025-34291/linux/vuls.py |
| Langflow is a tool for building and deploying AI-powered agents and workflows. In s prior to 1.9.0, the POST /api/v1/build_public_tmp/{flow_id}/flow endpoint allows building public flows without requiring authentication. When the optional data parameter is supplied, the endpoint uses attacker-controlled flow data (containing arbitrary Python code in node definitions) instead of the stored flow data from the database. This code is passed to exec() with zero sandboxing, resulting in unauthenticated remote code execution. | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2026-33017/linux/vuls.py |
| langflow remote code execution | 0 | 0 | 0 | 2 | linux/windows | pip |  | python/CVE-2026-17632/linux/vuls.py |
| langgraph | 1 | 1 | 0 | 0 | - | - | - | - |
| langgraph-checkpoint | 3 | 3 | 0 | 0 | - | - | - | - |
| langgraph-checkpoint   Linux | 0 | 0 | 0 | 3 | linux | pip |  | python/CVE-2025-64439/linux/vuls.py |
| langgraph-checkpoint-sqlite | 2 | 2 | 0 | 0 | - | - | - | - |
| langgraph-checkpoint-sqlite   Linux | 0 | 0 | 0 | 2 | linux | pip |  | python/CVE-2025-64104/linux/vuls.py |
| langgraph-checkpoint-sqlite   Windows | 0 | 0 | 0 | 2 | windows | pip |  | python/CVE-2025-64104/windows/vuls.py |
| langgraph-checkpoint   Windows | 0 | 0 | 0 | 3 | windows | pip |  | python/CVE-2025-64439/windows/vuls.py |
| langgraph   Linux | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-28277/linux/vuls.py |
| langgraph-sdk | 1 | 1 | 0 | 0 | - | - | - | - |
| langgraph-sdk   Linux | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-48776/linux/vuls.py |
| langgraph-sdk   Windows | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-48776/windows/vuls.py |
| langgraph   Windows | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-28277/windows/vuls.py |
| laravel | 2 | 2 | 0 | 2 | linux | cli_version, proc_cmdline_cwd |  | python/CVE-2018-15133/linux/vuls.py |
| layerslider | 1 | 1 | 0 | 0 | - | - | - | - |
| ldap | 1 | 1 | 0 | 0 | - | - | - | - |
| ldap-backend | 1 | 1 | 0 | 0 | - | - | - | - |
| ldapemail | 1 | 1 | 0 | 0 | - | - | - | - |
| learnpress | 4 | 4 | 0 | 0 | - | - | - | - |
| lemminx-parent | 3 | 3 | 0 | 0 | - | - | - | - |
| scriptler | 5 | 5 | 0 | 0 | - | - | - | - |
| leshan-core | 1 | 1 | 0 | 0 | - | - | - | - |
| letta | 1 | 1 | 0 | 0 | - | - | - | - |
| letta ai cli | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2025-51482/linux/vuls.py |
| lib-auth | 1 | 1 | 0 | 0 | - | - | - | - |
| libcurl | 2 | 2 | 0 | 0 | - | - | - | - |
| libpam4j | 1 | 1 | 0 | 0 | - | - | - | - |
| library | 2 | 2 | 0 | 0 | - | - | - | - |
| librsvg | 1 | 1 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2026-96889/linux/vuls.py |
| libssh2 | 1 | 1 | 0 | 0 | - | - | - | - |
| libssh2 out-of-bounds write (can debian/ubuntu) | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-55200/linux/vuls.py |
| libthrift | 5 | 5 | 0 | 0 | - | - | - | - |
| libvirt-slave | 4 | 4 | 0 | 0 | - | - | - | - |
| libxml2 | 1 | 1 | 0 | 0 | - | - | - | - |
| Liferay Portal | 0 | 0 | 0 | 1 | linux/windows | wmic_cim |  | python/CVE-2020-7961/linux/vuls.py |
| lift-webkit | 1 | 1 | 0 | 0 | - | - | - | - |
| light-oauth2 | 1 | 1 | 0 | 0 | - | - | - | - |
| lin-cms-core | 2 | 2 | 0 | 0 | - | - | - | - |
| link-column | 1 | 1 | 0 | 0 | - | - | - | - |
| linkis | 11 | 11 | 0 | 0 | - | - | - | - |
| linkis-datasource | 3 | 3 | 0 | 0 | - | - | - | - |
| linkis-engineconn | 1 | 1 | 0 | 0 | - | - | - | - |
| linkis-engineplugin-spark | 1 | 1 | 0 | 0 | - | - | - | - |
| linkis-metadata | 1 | 1 | 0 | 0 | - | - | - | - |
| linkis-metadata-query-service-jdbc | 1 | 1 | 0 | 0 | - | - | - | - |
| Linux | 3 | 3 | 0 | 0 | - | - | - | - |
| Linux Kernel | 13 | 13 | 0 | 0 | - | - | - | - |
| linux kernel af_alg concurrent write race condition | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2025-39964/linux/vuls.py |
| Linux kernel ARM local privilege escalation(can debian) | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2013-6282/linux/vuls.py |
| linux kernel ebtables snat arp rewrite out-of-bounds write | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-53266/linux/vuls.py |
| Linux kernel IPv4 use-after-free | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-98432/linux/vuls.py |
| Linux kernel ipv6 fraggap heap overflow (can debian/rhel/ubuntu) | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-53362/linux/vuls.py |
| Linux kernel local privilege escalation (can debian/rhel) | 0 | 0 | 0 | 2 | linux |  |  | python/CVE-2026-46243/linux/vuls.py |
| Linux kernel local privilege escalation (can ubuntu/debian) | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-31431/linux/vuls.py |
| linux kernel tls rx_list zero-length record improper check | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2025-39682/linux/vuls.py |
| linux kernel tun receive headroom integer underflow | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-81000/linux/vuls.py |
| linux kernel xfrm ah6 routing header segments_left out-of-bounds access | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-80844/linux/vuls.py |
| liquibase-core | 1 | 1 | 0 | 0 | - | - | - | - |
| liquibase-runner | 4 | 4 | 0 | 0 | - | - | - | - |
| list-git-branches-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| LiteLLM | 12 | 12 | 0 | 12 | linux/windows | pip, proc_cmdline_cwd |  | python/CVE-2026-33634/linux/vuls.py |
| litemall-wx-api | 1 | 1 | 0 | 0 | - | - | - | - |
| literate | 1 | 1 | 0 | 0 | - | - | - | - |
| lite-server | 1 | 1 | 0 | 0 | - | - | - | - |
| livewire | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2025-54068/linux/vuls.py |
| livy-server | 3 | 3 | 0 | 0 | - | - | - | - |
| LLama Factory | 2 | 2 | 0 | 0 | - | - | - | - |
| llama_index DuckDBVectorStore | 1 | 1 | 0 | 0 | - | - | - | - |
| loadcomplete | 1 | 1 | 0 | 0 | - | - | - | - |
| loaderio-jenkins-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| loadninja | 2 | 2 | 0 | 0 | - | - | - | - |
| local-s3-rest | 1 | 1 | 0 | 0 | - | - | - | - |
| lockable-resources | 2 | 2 | 0 | 0 | - | - | - | - |
| locked-files-report | 1 | 1 | 0 | 0 | - | - | - | - |
| log4j | 10 | 10 | 0 | 0 | - | - | - | - |
| log4j-1.2-api | 1 | 1 | 0 | 0 | - | - | - | - |
| log4j-core | 4 | 4 | 0 | 0 | - | - | - | - |
| Apache Log4j   for Linux | 0 | 0 | 0 | 1 | linux | jar_maps_fd |  | python/CVE-2021-45046/linux/vuls.py |
| Apache Log4j   for Windows | 0 | 0 | 0 | 1 | windows | jar_maps_fd |  | python/CVE-2021-45046/windows/vuls.py |
| log4j-layout-template-json | 1 | 1 | 0 | 0 | - | - | - | - |
| Logback | 1 | 1 | 0 | 0 | - | - | - | - |
| logback-classic | 2 | 2 | 0 | 0 | - | - | - | - |
| logback-core | 5 | 5 | 0 | 0 | - | - | - | - |
| log-command | 1 | 1 | 0 | 0 | - | - | - | - |
| logging-operator | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2026-54680/linux/vuls.py |
| log-parser | 1 | 1 | 0 | 0 | - | - | - | - |
| logstash | 1 | 1 | 0 | 0 | - | - | - | - |
| lra-coordinator-jar | 1 | 1 | 0 | 0 | - | - | - | - |
| lrs | 1 | 1 | 0 | 0 | - | - | - | - |
| lucee | 2 | 2 | 0 | 0 | - | - | - | - |
| lucene-replicator | 1 | 1 | 0 | 0 | - | - | - | - |
| lucene-search | 3 | 3 | 0 | 0 | - | - | - | - |
| lyo-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| lz4-java | 2 | 2 | 0 | 0 | - | - | - | - |
| m2release | 5 | 5 | 0 | 0 | - | - | - | - |
| mabl-integration | 5 | 5 | 0 | 0 | - | - | - | - |
| mac | 3 | 3 | 0 | 0 | - | - | - | - |
| macro-fullcalendar-pom | 2 | 2 | 0 | 0 | - | - | - | - |
| macro-plantuml-macro | 1 | 1 | 0 | 0 | - | - | - | - |
| macstadium-orka | 4 | 4 | 0 | 0 | - | - | - | - |
| magento | 1 | 1 | 0 | 1 | linux/windows | cli_version, crictl, host_file, nerdctl | composer.lock, installed.json | python/CVE-2026-48356/linux/vuls.py |
| magnolia-core | 5 | 5 | 0 | 0 | - | - | - | - |
| mailcommander | 1 | 1 | 0 | 0 | - | - | - | - |
| mailer | 5 | 5 | 0 | 0 | - | - | - | - |
| main | 4 | 4 | 0 | 0 | - | - | - | - |
| mammoth | 1 | 1 | 0 | 0 | - | - | - | - |
| manager-common | 3 | 3 | 0 | 0 | - | - | - | - |
| manager-dao | 5 | 5 | 0 | 0 | - | - | - | - |
| manager-pojo | 10 | 10 | 0 | 0 | - | - | - | - |
| manager-service | 4 | 4 | 0 | 0 | - | - | - | - |
| manager-workflow | 1 | 1 | 0 | 0 | - | - | - | - |
| mantis | 1 | 1 | 0 | 0 | - | - | - | - |
| mapbox-android-core | 1 | 1 | 0 | 0 | - | - | - | - |
| MariaDB | 3 | 3 | 0 | 0 | - | - | - | - |
| marimo | 1 | 1 | 0 | 0 | - | - | - | - |
| Marimo pre-auth RCE | 0 | 0 | 0 | 1 | linux | pip, proc_cmdline_cwd |  | python/CVE-2026-39987/linux/vuls.py |
| Marimo pre-auth RCE  (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-39987/windows/vuls.py |
| markdown-formatter | 1 | 1 | 0 | 0 | - | - | - | - |
| marked | 1 | 1 | 0 | 0 | - | - | - | - |
| Masa CMS | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd | package.json | python/CVE-2024-32640/linux/vuls.py |
| mashup-portlets-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| mask-passwords | 2 | 2 | 0 | 0 | - | - | - | - |
| masterstudy-lms-learning-management-system | 1 | 1 | 0 | 0 | - | - | - | - |
| mathworks-polyspace | 1 | 1 | 0 | 0 | - | - | - | - |
| matlab | 3 | 3 | 0 | 0 | - | - | - | - |
| matrix-android-sdk2 | 3 | 3 | 0 | 0 | - | - | - | - |
| matrix-auth | 3 | 3 | 0 | 0 | - | - | - | - |
| matrix-project | 5 | 5 | 0 | 0 | - | - | - | - |
| matrix-reloaded | 2 | 2 | 0 | 0 | - | - | - | - |
| mattermost | 2 | 2 | 0 | 0 | - | - | - | - |
| maven-archetype-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| maven-artifact-choicelistprovider | 2 | 2 | 0 | 0 | - | - | - | - |
| maven-compat | 1 | 1 | 0 | 0 | - | - | - | - |
| maven-metadata-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| maven-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| maven-release-cascade | 2 | 2 | 0 | 0 | - | - | - | - |
| maven-shared-utils | 1 | 1 | 0 | 0 | - | - | - | - |
| mayaa | 1 | 1 | 0 | 0 | - | - | - | - |
| mchange-commons-java | 1 | 1 | 0 | 0 | - | - | - | - |
| mcp | 6 | 6 | 0 | 0 | - | - | - | - |
| mcp-client-security | 1 | 1 | 0 | 0 | - | - | - | - |
| mcp-core | 2 | 2 | 0 | 0 | - | - | - | - |
| mcp DNS rebinding protection missing   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2025-66416/linux/vuls.py |
| mcp DNS rebinding protection missing   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2025-66416/windows/vuls.py |
| mcp malformed request unhandled exception DoS   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2025-53366/linux/vuls.py |
| mcp malformed request unhandled exception DoS   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2025-53366/windows/vuls.py |
| mcp-server | 1 | 1 | 0 | 0 | - | - | - | - |
| mcp session hijack via known session ID   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-52869/linux/vuls.py |
| mcp session hijack via known session ID   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-52869/windows/vuls.py |
| mcp streamable HTTP closed resource DoS   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2025-53365/linux/vuls.py |
| mcp streamable HTTP closed resource DoS   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2025-53365/windows/vuls.py |
| mcp task manager cross-session access   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-52870/linux/vuls.py |
| mcp task manager cross-session access   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-52870/windows/vuls.py |
| mcp websocket transport origin validation missing   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-59950/linux/vuls.py |
| mcp websocket transport origin validation missing   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-59950/windows/vuls.py |
| mdsal-artifacts | 1 | 1 | 0 | 0 | - | - | - | - |
| meliora-testlab | 1 | 1 | 0 | 0 | - | - | - | - |
| Memcached | 4 | 3 | 1 | 0 | - | - | - | - |
| mercurial | 5 | 5 | 0 | 0 | - | - | - | - |
| mesop | 1 | 1 | 0 | 1 | linux/windows | pip |  | python/CVE-2026-33054/linux/vuls.py |
| mesos | 8 | 8 | 0 | 0 | - | - | - | - |
| Metabase | 3 | 3 | 0 | 1 | linux/windows | proc_cmdline_cwd, wmic_cim |  | python/CVE-2026-72898/linux/vuls.py |
| metadata-extractor | 2 | 2 | 0 | 0 | - | - | - | - |
| metersphere | 1 | 1 | 0 | 0 | - | - | - | - |
| metrics | 1 | 1 | 0 | 0 | - | - | - | - |
| microcks | 1 | 1 | 0 | 0 | - | - | - | - |
| microcks-app | 1 | 1 | 0 | 0 | - | - | - | - |
| micronaut-context | 1 | 1 | 0 | 0 | - | - | - | - |
| micronaut-http | 1 | 1 | 0 | 0 | - | - | - | - |
| micronaut-http-client | 1 | 1 | 0 | 0 | - | - | - | - |
| micronaut-http-server | 2 | 2 | 0 | 0 | - | - | - | - |
| micronaut-http-server-netty | 1 | 1 | 0 | 0 | - | - | - | - |
| micronaut-inject | 1 | 1 | 0 | 0 | - | - | - | - |
| micronaut-json-core | 1 | 1 | 0 | 0 | - | - | - | - |
| micronaut-security-oauth2 | 1 | 1 | 0 | 0 | - | - | - | - |
| Microsoft Configuration Manager | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2024-43468/windows/vuls.py |
| Microsoft Exchange Server | 1 | 1 | 0 | 21 | windows | registry_uninstall |  | python/CVE-2018-8581/windows/vuls.py |
| Microsoft IIS 6.0 | 1 | 1 | 0 | 0 | - | - | - | - |
| Microsoft Internet Explorer ActiveX (icardie.dll) | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2013-3918/windows/vuls.py |
| Microsoft Internet Information Services | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2017-7269/windows/vuls.py |
| microsoft-kiota-abstractions | 1 | 1 | 0 | 0 | - | - | - | - |
| microsoft .net framework | 2 | 2 | 0 | 3 | windows |  |  | python/CVE-2017-8759/windows/vuls.py |
| Microsoft Office Sharepoint Server | 2 | 2 | 0 | 0 | - | - | - | - |
| Microsoft sharepoint | 0 | 0 | 0 | 4 | windows |  |  | python/CVE-2025-29793/windows/vuls.py |
| Microsoft SharePoint Server | 2 | 2 | 0 | 0 | - | - | - | - |
| Microsoft SMBv3 | 1 | 1 | 0 | 0 | - | - | - | - |
| Microsoft SQL Server Reporting Services | 1 | 1 | 0 | 0 | - | - | - | - |
| Microsoft Windows | 3 | 3 | 0 | 5 | windows |  |  | python/CVE-2019-0803/windows/vuls.py |
| Microsoft Windows Active Directory | 2 | 2 | 0 | 2 | windows |  |  | python/CVE-2021-42278/windows/vuls.py |
| Microsoft Windows Adobe Font Manager Library | 3 | 3 | 0 | 3 | windows |  |  | python/CVE-2016-7256/windows/vuls.py |
| Microsoft Windows Adobe Type Manager Library | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2015-2426/windows/vuls.py |
| Microsoft Windows AppX | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2019-1064/windows/vuls.py |
| Microsoft Windows CryptoAPI | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2020-0601/windows/vuls.py |
| Microsoft Windows CSRSS | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2016-0151/windows/vuls.py |
| Microsoft Windows DirectX | 0 | 0 | 0 | 2 | windows |  |  | python/CVE-2018-8405/windows/vuls.py |
| Microsoft Windows GDI+ | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2016-3393/windows/vuls.py |
| Microsoft Windows Group Policy | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2014-1812/windows/vuls.py |
| Microsoft Windows HTTP.sys | 2 | 2 | 0 | 2 | windows |  |  | python/CVE-2015-1635/windows/vuls.py |
| Microsoft Windows Scripting Engine | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2021-34448/windows/vuls.py |
| Microsoft Windows Installer SIP | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2020-1464/windows/vuls.py |
| Microsoft Windows Kerberos KDC | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2014-6324/windows/vuls.py |
| Microsoft Windows Kernel Cryptography | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2020-17087/windows/vuls.py |
| Microsoft Windows Kernel-Mode Driver | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2014-4148/windows/vuls.py |
| Microsoft Windows MMC | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2025-26633/windows/vuls.py |
| Microsoft Windows MSDT | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2022-30190/windows/vuls.py |
| Microsoft Windows MSHTML Platform | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2021-33742/windows/vuls.py |
| Microsoft Windows Netlogon | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2020-1472/windows/vuls.py |
| Microsoft Windows OLE Automation | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2014-6332/windows/vuls.py |
| Microsoft Windows OLE Packager | 2 | 2 | 0 | 2 | windows |  |  | python/CVE-2014-4114/windows/vuls.py |
| Microsoft Windows Print Spooler | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2021-1675/windows/vuls.py |
| Microsoft Windows Quartz / DirectShow | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2009-1537/windows/vuls.py |
| Microsoft Windows Secondary Logon | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2016-0099/windows/vuls.py |
| Microsoft Windows Server Service | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2008-4250/windows/vuls.py |
| Microsoft Windows Shell | 1 | 1 | 0 | 2 | windows |  |  | python/CVE-2010-2568/windows/vuls.py |
| Microsoft Windows SMB Server | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2019-0703/windows/vuls.py |
| Microsoft Windows SMBv3 | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2020-0796/windows/vuls.py |
| Microsoft Windows Support Diagnostic Tool | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2022-34713/windows/vuls.py |
| Microsoft Windows Task Scheduler | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2019-1069/windows/vuls.py |
| Microsoft Windows TS WebProxy | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2015-0016/windows/vuls.py |
| Microsoft Windows Win32k | 2 | 2 | 0 | 5 | windows |  |  | python/CVE-2011-3402/windows/vuls.py |
| Apache MINA | 1 | 1 | 0 | 0 | - | - | - | - |
| mina-core | 6 | 6 | 0 | 0 | - | - | - | - |
| min-dash | 1 | 1 | 0 | 0 | - | - | - | - |
| minio | 3 | 2 | 1 | 1 | linux | cli_version | RELEASE.2023-03-20T20-16-18Z | python/CVE-2023-28434/linux/vuls.py |
| miniorange-saml-sp | 7 | 7 | 0 | 0 | - | - | - | - |
| minio-storage | 1 | 1 | 0 | 0 | - | - | - | - |
| mirth connect | 1 | 1 | 0 | 2 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2023-37679/linux/vuls.py |
| mission-control-view | 1 | 1 | 0 | 0 | - | - | - | - |
| mleap-runtime_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| mlflow | 3 | 3 | 0 | 1 | linux/windows | pip |  | python/CVE-2025-15379/linux/vuls.py |
| mlflow server-side request forgery   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-64849/linux/vuls.py |
| mlflow server-side request forgery   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-64849/windows/vuls.py |
| mockserver | 1 | 1 | 0 | 0 | - | - | - | - |
| mod_cluster | 1 | 1 | 0 | 0 | - | - | - | - |
| mod_cluster-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| mod-data-export-spring | 1 | 1 | 0 | 0 | - | - | - | - |
| mod-remote-storage | 1 | 1 | 0 | 0 | - | - | - | - |
| mojarra-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| molecularfaces | 1 | 1 | 0 | 0 | - | - | - | - |
| mongodb | 2 | 2 | 0 | 0 | - | - | - | - |
| Mongodb Server | 3 | 3 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2025-14847/linux/vuls.py |
| mongo-express | 1 | 0 | 1 | 0 | - | - | - | - |
| mongo-java-driver | 1 | 1 | 0 | 0 | - | - | - | - |
| monitoring | 3 | 3 | 0 | 0 | - | - | - | - |
| monitor-remote-job | 1 | 1 | 0 | 0 | - | - | - | - |
| mpxj | 4 | 4 | 0 | 0 | - | - | - | - |
| mq-notifier | 1 | 1 | 0 | 0 | - | - | - | - |
| ms-basic | 2 | 2 | 0 | 0 | - | - | - | - |
| msgpack-core | 1 | 1 | 0 | 0 | - | - | - | - |
| ms-mcms | 37 | 37 | 0 | 0 | - | - | - | - |
| mssql-jdbc | 1 | 1 | 0 | 0 | - | - | - | - |
| mstest | 1 | 1 | 0 | 0 | - | - | - | - |
| mule | 2 | 2 | 0 | 0 | - | - | - | - |
| multibranch-scan-webhook-trigger | 1 | 1 | 0 | 0 | - | - | - | - |
| multiselect-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| mvel2 | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache MXNet | 1 | 1 | 0 | 0 | - | - | - | - |
| MyBatis | 1 | 1 | 0 | 0 | - | - | - | - |
| mybatis-plus | 1 | 1 | 0 | 0 | - | - | - | - |
| my-calendar | 1 | 1 | 0 | 0 | - | - | - | - |
| myfaces-core-module | 3 | 3 | 0 | 0 | - | - | - | - |
| myfaces-impl | 2 | 2 | 0 | 0 | - | - | - | - |
| my-geo-posts-free | 1 | 1 | 0 | 0 | - | - | - | - |
| Mysql | 1 | 1 | 0 | 0 | - | - | - | - |
| mysql-connector-j | 1 | 1 | 0 | 0 | - | - | - | - |
| mysql-connector-java | 7 | 7 | 0 | 0 | - | - | - | - |
| n8n | 3 | 3 | 0 | 3 | linux/windows | cli_version, npm |  | python/CVE-2025-68613/linux/vuls.py |
| nablarch-fw-web | 1 | 1 | 0 | 0 | - | - | - | - |
| nacos | 8 | 3 | 5 | 0 | - | - | - | - |
| nacos-client | 1 | 1 | 0 | 0 | - | - | - | - |
| nacos-common | 3 | 3 | 0 | 0 | - | - | - | - |
| nacos-spring-context | 1 | 1 | 0 | 0 | - | - | - | - |
| naginator | 1 | 1 | 0 | 0 | - | - | - | - |
| nanohttpd-nanolets | 1 | 1 | 0 | 0 | - | - | - | - |
| Navidrome | 1 | 1 | 0 | 1 | linux | rpm |  | python/CVE-2024-47062/linux/vuls.py |
| neethi | 3 | 3 | 0 | 0 | - | - | - | - |
| nekohtml | 1 | 1 | 0 | 0 | - | - | - | - |
| neko-htmlunit | 2 | 2 | 0 | 0 | - | - | - | - |
| neo4j | 4 | 4 | 0 | 0 | - | - | - | - |
| neo4j-cypher | 1 | 1 | 0 | 0 | - | - | - | - |
| neo4j-enterprise | 1 | 1 | 0 | 0 | - | - | - | - |
| neo4j-kernel | 1 | 1 | 0 | 0 | - | - | - | - |
| neoload-jenkins-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| nerrvana-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| nested-view | 2 | 2 | 0 | 0 | - | - | - | - |
| netbeans | 2 | 2 | 0 | 0 | - | - | - | - |
| .NET Framework | 1 | 1 | 0 | 0 | - | - | - | - |
| net.mingsoft:ms-mcms | 1 | 1 | 0 | 0 | - | - | - | - |
| net.opentsdb:opentsdb | 2 | 2 | 0 | 0 | - | - | - | - |
| net.sourceforge.collections:collections-generic | 1 | 1 | 0 | 0 | - | - | - | - |
| netsparker-cloud-scan | 3 | 3 | 0 | 0 | - | - | - | - |
| netty | 11 | 11 | 0 | 0 | - | - | - | - |
| netty-codec | 2 | 2 | 0 | 0 | - | - | - | - |
| netty-codec-classes-quic | 2 | 2 | 0 | 0 | - | - | - | - |
| netty-codec-dns | 1 | 1 | 0 | 0 | - | - | - | - |
| netty-codec-haproxy | 3 | 3 | 0 | 0 | - | - | - | - |
| netty-codec-http | 13 | 13 | 0 | 0 | - | - | - | - |
| netty-codec-http2 | 4 | 4 | 0 | 0 | - | - | - | - |
| netty-codec-http3 | 3 | 3 | 0 | 0 | - | - | - | - |
| netty-codec-mqtt | 1 | 1 | 0 | 0 | - | - | - | - |
| netty-codec-redis | 5 | 5 | 0 | 0 | - | - | - | - |
| netty-codec-smtp | 1 | 1 | 0 | 0 | - | - | - | - |
| netty-common | 2 | 2 | 0 | 0 | - | - | - | - |
| netty-handler | 9 | 9 | 0 | 0 | - | - | - | - |
| netty-handler-proxy | 1 | 1 | 0 | 0 | - | - | - | - |
| netty-incubator-codec-bhttp | 1 | 1 | 0 | 0 | - | - | - | - |
| netty-incubator-codec-ohttp | 3 | 3 | 0 | 0 | - | - | - | - |
| netty-incubator-codec-ohttp-hpke-native-boringssl | 1 | 1 | 0 | 0 | - | - | - | - |
| netty-incubator-codec-quic | 1 | 1 | 0 | 0 | - | - | - | - |
| netty-resolver-dns | 3 | 3 | 0 | 0 | - | - | - | - |
| netty-transport-native-epoll | 2 | 2 | 0 | 0 | - | - | - | - |
| netty-transport-sctp | 1 | 1 | 0 | 0 | - | - | - | - |
| neuvector-vulnerability-scanner | 5 | 5 | 0 | 0 | - | - | - | - |
| nevado-jms | 1 | 1 | 0 | 0 | - | - | - | - |
| nextflow | 1 | 1 | 0 | 0 | - | - | - | - |
| Next.js | 1 | 1 | 0 | 0 | - | - | - | - |
| Next.js and React Server Components | 0 | 0 | 0 | 1 | linux/windows |  | package.json | python/CVE-2025-55182/linux/vuls.py |
| nexus-core | 1 | 1 | 0 | 0 | - | - | - | - |
| nexus-jenkins-plugin | 4 | 4 | 0 | 0 | - | - | - | - |
| nexus-repository | 2 | 2 | 0 | 0 | - | - | - | - |
| Nexus Repository Manager | 5 | 5 | 0 | 0 | - | - | - | - |
| Nexus Repository Manager 2.x | 1 | 1 | 0 | 0 | - | - | - | - |
| nexus-task-runner | 2 | 2 | 0 | 0 | - | - | - | - |
| NG | 4 | 4 | 0 | 0 | - | - | - | - |
| nginx | 6 | 6 | 0 | 0 | - | - | - | - |
| Nginx Detection | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2026-9256/windows/vuls.py |
| Nginx Detection (Linux) | 0 | 0 | 0 | 3 | linux/windows | proc_cmdline_cwd |  | python/CVE-2026-40701/linux/vuls.py |
| Nginx PCRE Rewrite Detection (Linux) | 0 | 0 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2026-42945/linux/vuls.py |
| nginx-ui | 2 | 2 | 0 | 2 | linux/windows | cli_version |  | python/CVE-2026-27944/linux/vuls.py |
| nginxWebUI | 1 | 1 | 0 | 0 | - | - | - | - |
| ngrinder-core | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi | 23 | 23 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2023-34468/linux/vuls.py |
| nifi-asana-processors | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-cdc-mysql-bundle | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-dbcp-base | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-framework-cluster | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-framework-cluster-protocol | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-framework-core | 2 | 2 | 0 | 0 | - | - | - | - |
| nifi-jms-processors | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-jolt-transform-json-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-mongodb-services | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-other-graph-services-nar | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-registry-web-api | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-single-user-utils | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-standard-processors | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-stateless | 1 | 1 | 0 | 0 | - | - | - | - |
| nifi-web-api | 3 | 3 | 0 | 0 | - | - | - | - |
| nifi-web-ui | 2 | 2 | 0 | 0 | - | - | - | - |
| nimbus-jose-jwt | 6 | 6 | 0 | 0 | - | - | - | - |
| ninja-core | 1 | 1 | 0 | 0 | - | - | - | - |
| nippy | 1 | 1 | 0 | 0 | - | - | - | - |
| nltk | 4 | 4 | 0 | 2 | linux/windows | pip |  | python/CVE-2025-14009/linux/vuls.py |
| node-commons | 1 | 1 | 0 | 0 | - | - | - | - |
| node core | 2 | 2 | 0 | 0 | - | - | - | - |
| Node.js | 9 | 9 | 0 | 1 | linux/windows | registry_uninstall |  | python/CVE-2026-21636/linux/vuls.py |
| Nodejs Core | 2 | 2 | 0 | 0 | - | - | - | - |
| nodelabelparameter | 1 | 1 | 0 | 0 | - | - | - | - |
| nomad | 3 | 3 | 0 | 0 | - | - | - | - |
| NoneCMS(ThinkPHP) | 0 | 0 | 0 | 1 | linux/windows | wmic_cim |  | python/CVE-2018-20062/linux/vuls.py |
| nostromo | 1 | 1 | 0 | 0 | - | - | - | - |
| Nostromo nhttpd | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2019-16278/linux/vuls.py |
| notificationx | 1 | 1 | 0 | 0 | - | - | - | - |
| not-yet-commons-ssl | 1 | 1 | 0 | 0 | - | - | - | - |
| nouvola-divecloud | 2 | 2 | 0 | 0 | - | - | - | - |
| ntopng | 1 | 1 | 0 | 0 | - | - | - | - |
| nuget | 1 | 1 | 0 | 0 | - | - | - | - |
| nunit | 2 | 2 | 0 | 0 | - | - | - | - |
| nuprocess | 1 | 1 | 0 | 0 | - | - | - | - |
| nutch | 1 | 1 | 0 | 0 | - | - | - | - |
| nutzboot-parent | 3 | 3 | 0 | 0 | - | - | - | - |
| nuxeo-platform-oauth | 1 | 1 | 0 | 0 | - | - | - | - |
| NVIDIA Container Toolkit | 1 | 1 | 0 | 0 | - | - | - | - |
| nv-websocket-client | 1 | 1 | 0 | 0 | - | - | - | - |
| oak-core | 1 | 1 | 0 | 0 | - | - | - | - |
| Oathkeeper | 0 | 0 | 0 | 1 | linux/windows |  |  | python/CVE-2026-33494/linux/vuls.py |
| object-management | 1 | 1 | 0 | 0 | - | - | - | - |
| objectmodel | 1 | 1 | 0 | 0 | - | - | - | - |
| octobercms | 1 | 1 | 0 | 1 | linux |  | composer.lock | python/CVE-2021-32648/linux/vuls.py |
| octoperf | 5 | 5 | 0 | 0 | - | - | - | - |
| octopusdeploy | 2 | 2 | 0 | 0 | - | - | - | - |
| odata4j-core | 2 | 2 | 0 | 0 | - | - | - | - |
| odata-client-core | 3 | 3 | 0 | 0 | - | - | - | - |
| odata-client-proxy | 1 | 1 | 0 | 0 | - | - | - | - |
| ode | 1 | 1 | 0 | 0 | - | - | - | - |
| odl-sfc-openflow-renderer | 2 | 2 | 0 | 0 | - | - | - | - |
| OFBiz | 9 | 7 | 2 | 5 | linux/windows | crictl, docker, host_file, jar_maps_fd, nerdctl, proc_cmdline_cwd, wmic_cim, wsl | VERSION | python/CVE-2024-32113/linux/vuls.py |
| ognl | 1 | 1 | 0 | 0 | - | - | - | - |
| oic-auth | 8 | 8 | 0 | 0 | - | - | - | - |
| oidc-authenticator | 2 | 2 | 0 | 0 | - | - | - | - |
| oidc-provider | 1 | 1 | 0 | 0 | - | - | - | - |
| okhttp | 2 | 2 | 0 | 0 | - | - | - | - |
| okio | 1 | 1 | 0 | 0 | - | - | - | - |
| okta-sdk-root | 2 | 2 | 0 | 0 | - | - | - | - |
| ollama | 16 | 16 | 0 | 0 | - | - | - | - |
| ollama Linux | 0 | 0 | 0 | 15 | linux | cli_version |  | python/CVE-2024-12055/linux/vuls.py |
| ollama Windows | 0 | 0 | 0 | 15 | windows | cli_version |  | python/CVE-2024-12055/windows/vuls.py |
| omnifaces | 1 | 1 | 0 | 0 | - | - | - | - |
| one-java-agent-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| onos-archetypes | 2 | 2 | 0 | 0 | - | - | - | - |
| onos-base | 1 | 1 | 0 | 0 | - | - | - | - |
| ontrack | 2 | 2 | 0 | 0 | - | - | - | - |
| oozie-core | 3 | 3 | 0 | 0 | - | - | - | - |
| openam | 3 | 3 | 0 | 2 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2021-35464/linux/vuls.py |
| openam-auth-msisdn | 1 | 1 | 0 | 0 | - | - | - | - |
| openam-auth-oauth2 | 1 | 1 | 0 | 0 | - | - | - | - |
| openam-auth-webauthn | 1 | 1 | 0 | 0 | - | - | - | - |
| openam-core | 3 | 3 | 0 | 0 | - | - | - | - |
| openam-core-rest | 1 | 1 | 0 | 0 | - | - | - | - |
| openam-federation | 1 | 1 | 0 | 0 | - | - | - | - |
| openam-federation-library | 3 | 3 | 0 | 0 | - | - | - | - |
| openam-scripting | 1 | 1 | 0 | 0 | - | - | - | - |
| openam-oauth2 | 5 | 5 | 0 | 0 | - | - | - | - |
| openam-push-notification | 1 | 1 | 0 | 0 | - | - | - | - |
| openam-radius | 1 | 1 | 0 | 0 | - | - | - | - |
| openapi-generator | 2 | 2 | 0 | 0 | - | - | - | - |
| openapi-generator-maven-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| openapi-generator-online | 2 | 2 | 0 | 0 | - | - | - | - |
| openapi-generator-project | 1 | 1 | 0 | 0 | - | - | - | - |
| openbsd | 3 | 3 | 0 | 0 | - | - | - | - |
| OpenC3 COSMOS | 0 | 0 | 0 | 1 | linux/windows | docker, gem |  | python/CVE-2025-68271/linux/vuls.py |
| opencast-common | 5 | 5 | 0 | 0 | - | - | - | - |
| opencast-common-jpa-impl | 1 | 1 | 0 | 0 | - | - | - | - |
| opencast-elasticsearch-impl | 1 | 1 | 0 | 0 | - | - | - | - |
| opencast-ingest-service-impl | 2 | 2 | 0 | 0 | - | - | - | - |
| opencast-kernel | 6 | 6 | 0 | 0 | - | - | - | - |
| opencast-oaipmh-api | 1 | 1 | 0 | 0 | - | - | - | - |
| opencast-user-interface-configuration | 1 | 1 | 0 | 0 | - | - | - | - |
| openclaw Authentication bypass in Matrix plugin DM allowlist matching through display name impersonation | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28471/linux/vuls.py |
| openclaw Authentication bypass in voice-call plugin webhook verification via manipulated forwarded headers | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28465/linux/vuls.py |
| openclaw Authorization bypass allowing authenticated clients to inject approval control fields to execute arbitrary commands on connected node hosts | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28466/linux/vuls.py |
| openclaw Authorization bypass where clients with operator.write scope can approve or deny exec approval requests via /approve chat command | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28473/linux/vuls.py |
| openclaw BlueBubbles webhook authentication bypass via loopback remoteAddress without validating forwarding headers | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-29613/linux/vuls.py |
| openclaw (clawdbot) | 60 | 60 | 0 | 0 | - | - | - | - |
| openclaw Code execution via unconstrained hook module paths in Gateway component | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28456/linux/vuls.py |
| openclaw Code injection in applySkillConfigenvOverrides | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-4039/linux/vuls.py |
| openclaw Command hijacking via PATH environment variable manipulation in node-host execution | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-29610/linux/vuls.py |
| openclaw Command injection bypass in exec approvals allowlist through command substitution syntax | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28470/linux/vuls.py |
| openclaw Command injection in s/update-clawtributors.ts via malicious commit author email | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-26323/linux/vuls.py |
| openclaw Cron webhook delivery SSRF - fetch() bypasses SSRF policy checks allowing access to private/internal endpoints | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-27488/linux/vuls.py |
| openclaw Denial of service in web_fetch tool via memory exhaustion from oversized/deeply nested HTML | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28394/linux/vuls.py |
| openclaw Discord审核操作身份伪造：非管理员可伪造身份执行审核操作 | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-27484/linux/vuls.py |
| openclaw Docker沙箱配置注入：危险Docker选项可导致容器逃逸 | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-27002/linux/vuls.py |
| openclaw DoS in fetchWithGuard function allocating entire response payloads before enforcing maxBytes limits | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-29609/linux/vuls.py |
| openclaw DoS in webhook handlers buffering request bodies without strict byte or time limits | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28478/linux/vuls.py |
| openclaw Feishu extension allowed sendMediaFeishu to treat attacker-controlled mediaUrl values as local filesystem paths, enabling local file exfiltration | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-26321/linux/vuls.py |
| openclaw Gateway tool accepted tool-supplied gatewayUrl without sufficient restrictions, allowing SSRF attacks and outbound WebSocket connections to arbitrary targets | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-26322/linux/vuls.py |
| openclaw iMessage group authorization bypass via DM pairing store | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-26328/linux/vuls.py |
| openclaw Information disclosure in MS Teams attachment downloader leaking bearer tokens to allowlisted suffix domains | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28481/linux/vuls.py |
| openclaw Local file inclusion in BlueBubbles extension media path handling allowing arbitrary file read | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-29611/linux/vuls.py |
| openclaw macOS desktop client deep link confirmation dialog displayed only first 240 characters but executed full message, allowing attackers to hide malicious payload | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-26320/linux/vuls.py |
| openclaw macOS命令注入：Claude CLI密钥链凭证刷新存在OS命令注入 | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-27487/linux/vuls.py |
| openclaw Mismatch between rawCommand and command[] in system.run handler | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-26325/linux/vuls.py |
| openclaw Missing authentication in Browser Relay WebSocket endpoint allowing unauthorized access | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28458/linux/vuls.py |
| openclaw Missing webhook secret validation in Telegram webhook mode allowing unauthenticated requests | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28454/linux/vuls.py |
| openclaw Nextcloud Talk plugin allowlist bypass via mutable actor.name display name field matching | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28474/linux/vuls.py |
| openclaw OAuth state validation bypass in manual Chutes login flow allowing CSRF protection bypass | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28477/linux/vuls.py |
| openclaw OpenClaw arbitrary file path traversal in isValidMedia() function | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-25475/linux/vuls.py |
| openclaw OpenClaw BlueBubbles iMessage channel plugin authentication bypass | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-26316/linux/vuls.py |
| openclaw OpenClaw browser-facing localhost mutation routes accepted cross-origin browser requests without explicit Origin/Referer validation, allowing malicious websites to trigger unauthorized state changes | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-26317/linux/vuls.py |
| openclaw OpenClaw Docker sandbox command injection due to unsafe PATH environment variable handling | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-24763/linux/vuls.py |
| openclaw OpenClaw gateway WebSocket connect handshake allows skipping device identity checks when auth.token is present but not validated | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28472/linux/vuls.py |
| openclaw OpenClaw improper network binding in Chrome extension relay server that treats wildcard hosts as loopback addresses | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28395/linux/vuls.py |
| openclaw OpenClaw path traversal in plugin installation allowing malicious plugin packages to escape extensions directory | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28447/linux/vuls.py |
| openclaw OpenClaw Telegram webhook secret token verification bypass | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-25474/linux/vuls.py |
| openclaw OpenClaw Twitch plugin improper authorization failing to enforce allowFrom allowlist when allowedRoles is empty | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28448/linux/vuls.py |
| openclaw OpenClaw voice-call extension authentication bypass in inbound allowlist policy validation | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28446/linux/vuls.py |
| openclaw Path traversal in apply_patch function | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-32060/linux/vuls.py |
| openclaw Path traversal in browser control API allowing writes outside temp directories via trace and download endpoints | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28462/linux/vuls.py |
| openclaw Path traversal in sessionFile parameter allowing arbitrary file write outside sessions directory | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28459/linux/vuls.py |
| openclaw Path traversal in TAR archive extraction allowing files to be written outside intended directory | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28453/linux/vuls.py |
| openclaw SHA-1 hash collision for sandbox identifier cache keys causing cache poisoning | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28479/linux/vuls.py |
| openclaw skills.status discloses secrets via configChecks | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-26326/linux/vuls.py |
| openclaw Slack slash-command handler privilege escalation via dmPolicy open configuration | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28392/linux/vuls.py |
| openclaw SSRF in attachment and media URL hydration allowing remote attackers to fetch arbitrary HTTP URLs | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28467/linux/vuls.py |
| openclaw SSRF in Feishu extension allowing attackers to fetch remote URLs without protection | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28451/linux/vuls.py |
| openclaw SSRF in Tlon Urbit extension via user-provided base URLs without proper validation | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28476/linux/vuls.py |
| openclaw SSRF protection bypass using IPv4-mapped IPv6 literals | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-26324/linux/vuls.py |
| openclaw Telegram allowlist bypass using mutable usernames instead of immutable numeric sender IDs | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28480/linux/vuls.py |
| openclaw Telnyx webhook handler accepted unsigned inbound webhook requests when telnyx.publicKey is not configured, enabling unauthenticated callers to forge Telnyx events | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-26319/linux/vuls.py |
| openclaw Timing side-channel attack in hook token validation allowing token inference through timing measurements | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28464/linux/vuls.py |
| openclaw Timing side-channel in hook token validation using non-constant-time string comparison | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28475/linux/vuls.py |
| openclaw tools.exec.safeBins validation bypass via GNU long-option abbreviations in allowlist mode | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28363/linux/vuls.py |
| openclaw Webhook routing in Google Chat monitor allowing cross-account policy context misrouting | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-28469/linux/vuls.py |
| openclaw Webhook signature-verification bypass in voice-call extension when tunnel.allowNgrokFreeTierLoopbackBypass is enabled | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-29606/linux/vuls.py |
| openclaw WebSocket media-stream DoS | 0 | 0 | 0 | 1 | linux/windows | cli_version, npm |  | python/CVE-2026-32062/linux/vuls.py |
| openclaw Windows cmd.exe metacharacter validation bypass in allowlist-gated exec requests | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-28391/linux/vuls.py |
| openclaw 路径遍历/任意文件读取漏洞：browser工具的upload操作可读取任意文件 | 0 | 0 | 0 | 1 | linux/windows | cli_version |  | python/CVE-2026-26329/linux/vuls.py |
| opencms-core | 31 | 31 | 0 | 0 | - | - | - | - |
| OpenCode | 2 | 2 | 0 | 0 | - | - | - | - |
| opencode   , only for brew install | 0 | 0 | 0 | 2 | linux |  |  | python/CVE-2026-22812/linux/vuls.py |
| opencode   , only for choco install. | 0 | 0 | 0 | 2 | windows |  | package.json | python/CVE-2026-22812/windows/vuls.py |
| opencrx-client | 3 | 3 | 0 | 0 | - | - | - | - |
| opencrx-core | 1 | 1 | 0 | 0 | - | - | - | - |
| opencrx-core-models | 8 | 8 | 0 | 0 | - | - | - | - |
| opendaylight-karaf-resources | 1 | 1 | 0 | 0 | - | - | - | - |
| opendj-server-legacy | 2 | 2 | 0 | 0 | - | - | - | - |
| openemr | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2024-22611/linux/vuls.py |
| openfire | 2 | 2 | 0 | 0 | - | - | - | - |
| openflowplugin | 2 | 2 | 0 | 0 | - | - | - | - |
| openhands | 1 | 1 | 0 | 1 | linux/windows | pip |  | python/CVE-2026-33718/linux/vuls.py |
| openid | 5 | 5 | 0 | 0 | - | - | - | - |
| openid4java | 1 | 1 | 0 | 0 | - | - | - | - |
| openid-connect-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| openid-connect-server | 2 | 2 | 0 | 0 | - | - | - | - |
| openjdk | 2 | 2 | 0 | 2 | linux | rpm |  | python/CVE-2013-0431/linux/vuls.py |
| openjpa | 1 | 1 | 0 | 0 | - | - | - | - |
| openmeetings-db | 1 | 1 | 0 | 0 | - | - | - | - |
| openmeetings-install | 1 | 1 | 0 | 0 | - | - | - | - |
| openmeetings-parent | 25 | 25 | 0 | 0 | - | - | - | - |
| OpenMetadata | 1 | 1 | 0 | 0 | - | - | - | - |
| openmetadata-sdk | 1 | 1 | 0 | 0 | - | - | - | - |
| openmetadata-service | 3 | 3 | 0 | 0 | - | - | - | - |
| openmrs-api | 1 | 1 | 0 | 0 | - | - | - | - |
| openmrs-web | 2 | 2 | 0 | 0 | - | - | - | - |
| opennlp-tools | 4 | 4 | 0 | 0 | - | - | - | - |
| opennms | 8 | 8 | 0 | 0 | - | - | - | - |
| opennms-base-assembly | 1 | 1 | 0 | 0 | - | - | - | - |
| opennms-web-api | 1 | 1 | 0 | 0 | - | - | - | - |
| opennms-webapp | 5 | 5 | 0 | 0 | - | - | - | - |
| opennms-webapp-rest | 2 | 2 | 0 | 0 | - | - | - | - |
| openrefine | 3 | 3 | 0 | 0 | - | - | - | - |
| openremote-manager | 3 | 3 | 0 | 0 | - | - | - | - |
| opensaml | 2 | 2 | 0 | 0 | - | - | - | - |
| opensearch | 1 | 1 | 0 | 0 | - | - | - | - |
| opensearch-common | 1 | 1 | 0 | 0 | - | - | - | - |
| opensearch-observability | 1 | 1 | 0 | 0 | - | - | - | - |
| opensearch-reports-scheduler | 1 | 1 | 0 | 0 | - | - | - | - |
| opensearch-security | 7 | 7 | 0 | 0 | - | - | - | - |
| openshift-deployer | 7 | 7 | 0 | 0 | - | - | - | - |
| openshift-login | 2 | 2 | 0 | 0 | - | - | - | - |
| openshift-pipeline | 2 | 2 | 0 | 0 | - | - | - | - |
| opensmtpd | 1 | 1 | 0 | 0 | - | - | - | - |
| OpenSMTPD remote code execution | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2020-7247/linux/vuls.py |
| OpenSSH | 2 | 2 | 0 | 0 | - | - | - | - |
| OpenSSL | 5 | 5 | 0 | 0 | - | - | - | - |
| openstack-cloud | 1 | 1 | 0 | 0 | - | - | - | - |
| openstack-heat | 3 | 3 | 0 | 0 | - | - | - | - |
| open-stf | 1 | 1 | 0 | 0 | - | - | - | - |
| opentelemetry | 1 | 1 | 0 | 0 | - | - | - | - |
| opentelemetry-api | 1 | 1 | 0 | 0 | - | - | - | - |
| opentelemetry-javaagent | 1 | 1 | 0 | 0 | - | - | - | - |
| opentsdb | 5 | 5 | 0 | 0 | - | - | - | - |
| open_webui | 52 | 52 | 0 | 52 | linux/windows | pip |  | python/CVE-2025-46719/linux/vuls.py |
| opsgenie | 2 | 2 | 0 | 0 | - | - | - | - |
| opti-marketing | 1 | 1 | 0 | 0 | - | - | - | - |
| oracle | 2 | 2 | 0 | 0 | - | - | - | - |
| oracle-cloud-infrastructure-compute | 1 | 1 | 0 | 0 | - | - | - | - |
| oracle-cloud-infrastructure-compute-classic | 2 | 2 | 0 | 0 | - | - | - | - |
| Oracle Database Server | 7 | 7 | 0 | 0 | - | - | - | - |
| Oracle E-Business | 1 | 1 | 0 | 0 | - | - | - | - |
| Oracle Java | 1 | 1 | 0 | 0 | - | - | - | - |
| Oracle Java SE JRE remote code execution | 0 | 0 | 0 | 7 | linux |  |  | python/CVE-2011-3544/linux/vuls.py |
| Oracle Java SE JRE remote code execution (Windows) | 0 | 0 | 0 | 7 | windows |  |  | python/CVE-2011-3544/windows/vuls.py |
| Oracle Java SE和Oracle GraalVM | 1 | 1 | 0 | 0 | - | - | - | - |
| Oracle JDK | 1 | 1 | 0 | 0 | - | - | - | - |
| Oracle JRE remote code execution | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2010-0840/linux/vuls.py |
| Oracle JRE remote code execution (Windows) | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2010-0840/windows/vuls.py |
| Oracle MySQL | 5 | 5 | 0 | 0 | - | - | - | - |
| Oracle WebLogic | 5 | 5 | 0 | 0 | - | - | - | - |
| Oracle Weblogic Serve | 1 | 1 | 0 | 0 | - | - | - | - |
| Oracle WebLogic Server | 4 | 4 | 0 | 0 | - | - | - | - |
| orb-connector | 1 | 1 | 0 | 0 | - | - | - | - |
| orc | 1 | 1 | 0 | 0 | - | - | - | - |
| orca-core | 2 | 2 | 0 | 0 | - | - | - | - |
| org.apache.activemq:activemq-client | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.commons:commons-collections4 | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.directory.studio.ldapbrowser.core | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.directory.studio.parent | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.dolphinscheduler:dolphinscheduler | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.felix.healthcheck.webconsoleplugin | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.felix.http.webconsoleplugin | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.felix.webconsole | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.hugegraph:hugegraph-server | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.karaf.config.core | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.karaf.decanter.collector.log.socket | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.karaf.management.server | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.karaf.specs.java.xml | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.kylin:kylin | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.portals.jetspeed-2:jetspeed | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.servicemix.bundles:org.apache.se | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.servicemix.bundles:org.apache.servicemix.bundles.collections-generic | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.shenyu:shenyu-admin | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.api | 2 | 2 | 0 | 0 | - | - | - | - |
| org.apache.sling.auth.core | 2 | 2 | 0 | 0 | - | - | - | - |
| org.apache.sling.cms | 3 | 3 | 0 | 0 | - | - | - | - |
| org.apache.sling.commons.json | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.commons.messaging.mail | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.engine | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.i18n | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.jcr.base | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.jcr.contentloader | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.resourcemerger | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.servlets.post | 3 | 3 | 0 | 0 | - | - | - | - |
| org.apache.sling.servlets.resolver | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.sling.xss | 3 | 3 | 0 | 0 | - | - | - | - |
| org.apache.solr:solr-core | 2 | 2 | 0 | 0 | - | - | - | - |
| org.apache.streampipes:streampipes-resource-management | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.struts:struts2-core | 7 | 7 | 0 | 0 | - | - | - | - |
| org.apache.struts:struts2-rest-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| org.apache.struts.xwork:xwork-core | 3 | 3 | 0 | 0 | - | - | - | - |
| org.codehaus.groovy:groovy | 1 | 1 | 0 | 0 | - | - | - | - |
| org.codehaus.groovy:groovy-all | 1 | 1 | 0 | 0 | - | - | - | - |
| org.eclipse.birt.report.viewer | 1 | 1 | 0 | 0 | - | - | - | - |
| org.eclipse.jdt.ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.eclipse.jgit | 3 | 3 | 0 | 0 | - | - | - | - |
| org.eclipse.kura.web2 | 1 | 1 | 0 | 0 | - | - | - | - |
| org.eclipse.paho.client.mqttv3 | 1 | 1 | 0 | 0 | - | - | - | - |
| org.eclipse.vorto.core | 1 | 1 | 0 | 0 | - | - | - | - |
| org.eclipse.xtend.core | 1 | 1 | 0 | 0 | - | - | - | - |
| org.geoserver.extension:gs-wps-core | 1 | 1 | 0 | 0 | - | - | - | - |
| org.geotools:gt-app-schema | 1 | 1 | 0 | 0 | - | - | - | - |
| org.geotools:gt-complex | 1 | 1 | 0 | 0 | - | - | - | - |
| org.geotools.xsd:gt-xsd-core | 1 | 1 | 0 | 0 | - | - | - | - |
| org.hl7.fhir.convertors | 5 | 5 | 0 | 0 | - | - | - | - |
| org.hl7.fhir.core | 2 | 2 | 0 | 0 | - | - | - | - |
| org.hl7.fhir.dstu2 | 1 | 1 | 0 | 0 | - | - | - | - |
| org.hl7.fhir.dstu2016may | 2 | 2 | 0 | 0 | - | - | - | - |
| org.hl7.fhir.publisher.cli | 2 | 2 | 0 | 0 | - | - | - | - |
| org.hl7.fhir.utilities | 1 | 1 | 0 | 0 | - | - | - | - |
| org.hl7.fhir.validation | 1 | 1 | 0 | 0 | - | - | - | - |
| org.hsqldb:hsqldb | 1 | 1 | 0 | 0 | - | - | - | - |
| org.jeecgframework.boot:jeecg-boot-common | 2 | 2 | 0 | 0 | - | - | - | - |
| org.jeecgframework.boot:jeecg-boot-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| org.jenkinsci.plugins:pipeline-model-definition | 2 | 2 | 0 | 0 | - | - | - | - |
| org.jenkins-ci.plugins:script-security | 4 | 4 | 0 | 0 | - | - | - | - |
| org.jenkins-ci.plugins.workflow:workflow-cps | 1 | 1 | 0 | 0 | - | - | - | - |
| org.jenkins-ci.plugins.workflow:workflow-cps-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| org.keycloak:keycloak-services | 1 | 1 | 0 | 0 | - | - | - | - |
| org.openhab.ui.cometvisu | 4 | 4 | 0 | 0 | - | - | - | - |
| org.open-metadata:openmetadata-service | 2 | 2 | 0 | 0 | - | - | - | - |
| org.opennms.core.daemon | 1 | 1 | 0 | 0 | - | - | - | - |
| org.opennms.core.xml | 1 | 1 | 0 | 0 | - | - | - | - |
| org.opennms.features.measurements | 1 | 1 | 0 | 0 | - | - | - | - |
| org.restlet | 4 | 4 | 0 | 0 | - | - | - | - |
| org.restlet.ext.jaxrs | 1 | 1 | 0 | 0 | - | - | - | - |
| org.richfaces:richfaces-core | 2 | 2 | 0 | 0 | - | - | - | - |
| org.scala-lang:scala-library | 1 | 1 | 0 | 0 | - | - | - | - |
| org.springframework.cloud:spring-cloud-skipper | 1 | 1 | 0 | 0 | - | - | - | - |
| org.springframework.data:spring-data-rest-core | 1 | 1 | 0 | 0 | - | - | - | - |
| org.springframework.security.oauth:spring-security-oauth2 | 2 | 2 | 0 | 0 | - | - | - | - |
| org.springframework:spring-web | 1 | 1 | 0 | 0 | - | - | - | - |
| org.torpedoquery | 1 | 1 | 0 | 0 | - | - | - | - |
| org.webjars.npm:jsonpath-plus | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.apimgt.api | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.apimgt.impl | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.identity.application.authentication.endpoint.util | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.identity.application.authentication.framework | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.identity.input.validation.mgt | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.identity.user.store.configuration.ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.localentry | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.logging.view.ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.carbon.messageflows.ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.wso2.transport.http.netty | 1 | 1 | 0 | 0 | - | - | - | - |
| org.xwiki.platform:xwiki-platform-administration-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.xwiki.platform:xwiki-platform-help-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.xwiki.platform:xwiki-platform-search-solr-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.xwiki.platform:xwiki-platform-search-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.xwiki.platform:xwiki-platform-skin-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| org.xwiki.platform:xwiki-platform-uiextension-api | 1 | 1 | 0 | 0 | - | - | - | - |
| org.yaml:snakeyaml | 1 | 1 | 0 | 0 | - | - | - | - |
| orientdb-server | 1 | 1 | 0 | 0 | - | - | - | - |
| orientdb-studio | 2 | 2 | 0 | 0 | - | - | - | - |
| ory oathkeeper | 1 | 1 | 0 | 0 | - | - | - | - |
| oscore | 1 | 1 | 0 | 0 | - | - | - | - |
| OTP | 1 | 1 | 0 | 0 | - | - | - | - |
| owasp-java-html-sanitizer | 3 | 3 | 0 | 0 | - | - | - | - |
| ownCloud | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2023-49105/linux/vuls.py |
| ownCloud graphapi | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2023-49103/linux/vuls.py |
| ownership | 5 | 5 | 0 | 0 | - | - | - | - |
| oxauth-common | 1 | 1 | 0 | 0 | - | - | - | - |
| ozone | 1 | 1 | 0 | 0 | - | - | - | - |
| ozone-main | 8 | 8 | 0 | 0 | - | - | - | - |
| p4 | 4 | 4 | 0 | 0 | - | - | - | - |
| paaslane-estimate | 4 | 4 | 0 | 0 | - | - | - | - |
| pac4j-core | 2 | 2 | 0 | 0 | - | - | - | - |
| pac4j-jwt | 1 | 1 | 0 | 0 | - | - | - | - |
| pac4j-oidc | 1 | 1 | 0 | 0 | - | - | - | - |
| pac4j-saml | 1 | 1 | 0 | 0 | - | - | - | - |
| packageversion | 1 | 1 | 0 | 0 | - | - | - | - |
| pagehelper | 1 | 1 | 0 | 0 | - | - | - | - |
| paid-memberships-pro | 2 | 2 | 0 | 0 | - | - | - | - |
| pandora_fms | 2 | 2 | 0 | 2 | linux |  |  | python/CVE-2024-11320/linux/vuls.py |
| pangolin-testrail-connector | 1 | 1 | 0 | 0 | - | - | - | - |
| papercut_mf | 5 | 5 | 0 | 0 | - | - | - | - |
| PaperCut NG | 0 | 0 | 0 | 5 | linux | proc_cmdline_cwd | version.txt | python/CVE-2023-2533/linux/vuls.py |
| para-core | 2 | 2 | 0 | 0 | - | - | - | - |
| parameterized-remote-trigger | 1 | 1 | 0 | 0 | - | - | - | - |
| parameterized-trigger | 2 | 2 | 0 | 0 | - | - | - | - |
| para-server | 2 | 2 | 0 | 0 | - | - | - | - |
| parasoft-findings | 1 | 1 | 0 | 0 | - | - | - | - |
| parent | 10 | 10 | 0 | 0 | - | - | - | - |
| parquet | 1 | 1 | 0 | 0 | - | - | - | - |
| parquet-avro | 2 | 2 | 0 | 0 | - | - | - | - |
| Parse Server | 3 | 3 | 0 | 1 | linux/windows | docker, npm, proc_cmdline_cwd, wmic_cim | package.json | python/CVE-2026-30966/linux/vuls.py |
| parsson | 1 | 1 | 0 | 0 | - | - | - | - |
| partial-release-manager | 1 | 1 | 0 | 0 | - | - | - | - |
| payara | 1 | 1 | 0 | 0 | - | - | - | - |
| payara-aggregator | 1 | 1 | 0 | 0 | - | - | - | - |
| payara-bom | 1 | 1 | 0 | 0 | - | - | - | - |
| payplus-payment-gateway | 1 | 1 | 0 | 0 | - | - | - | - |
| pdfbox | 8 | 8 | 0 | 0 | - | - | - | - |
| pdfbox-examples | 2 | 2 | 0 | 0 | - | - | - | - |
| pebble | 2 | 2 | 0 | 0 | - | - | - | - |
| pebble-project | 1 | 1 | 0 | 0 | - | - | - | - |
| pegdown-formatter | 1 | 1 | 0 | 0 | - | - | - | - |
| percona | 1 | 1 | 0 | 0 | - | - | - | - |
| perfecto | 2 | 2 | 0 | 0 | - | - | - | - |
| perfectomobile | 1 | 1 | 0 | 0 | - | - | - | - |
| perforce | 2 | 2 | 0 | 0 | - | - | - | - |
| performance | 1 | 1 | 0 | 0 | - | - | - | - |
| perfpublisher | 1 | 1 | 0 | 0 | - | - | - | - |
| periodicbackup | 1 | 1 | 0 | 0 | - | - | - | - |
| persona | 1 | 1 | 0 | 0 | - | - | - | - |
| pf4j | 4 | 4 | 0 | 0 | - | - | - | - |
| pgAdmin | 1 | 1 | 0 | 0 | - | - | - | - |
| pgjdbc-aggregate | 1 | 1 | 0 | 0 | - | - | - | - |
| phabricator-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| ph-json | 1 | 1 | 0 | 0 | - | - | - | - |
| phoenix-autotest | 4 | 4 | 0 | 0 | - | - | - | - |
| PHP | 8 | 8 | 0 | 2 | linux/windows | dpkg, jar_maps_fd, rpm | VERSION_CODENAME, VERSION_ID | python/CVE-2026-109618/linux/vuls.py |
| phpmailer_project | 1 | 1 | 0 | 0 | - | - | - | - |
| phpMyAdmin | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2009-1151/linux/vuls.py |
| PhpStudy | 1 | 0 | 1 | 0 | - | - | - | - |
| PHPUnit | 1 | 1 | 0 | 0 | - | - | - | - |
| PHP Valinor | 1 | 1 | 0 | 0 | - | - | - | - |
| picketlink-common | 1 | 1 | 0 | 0 | - | - | - | - |
| picketlink-tomcat-common | 1 | 1 | 0 | 0 | - | - | - | - |
| Pi-hole | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2020-8816/linux/vuls.py |
| Apache Pinot | 2 | 2 | 0 | 0 | - | - | - | - |
| pinot-broker | 1 | 1 | 0 | 0 | - | - | - | - |
| pinot-controller | 1 | 1 | 0 | 0 | - | - | - | - |
| pipeline-aggregator-view | 2 | 2 | 0 | 0 | - | - | - | - |
| pipeline-aws | 1 | 1 | 0 | 0 | - | - | - | - |
| pipeline-build-step | 4 | 4 | 0 | 0 | - | - | - | - |
| pipeline-classpath | 1 | 1 | 0 | 0 | - | - | - | - |
| pipeline-githubnotify-step | 2 | 2 | 0 | 0 | - | - | - | - |
| pipeline-groovy-lib | 2 | 2 | 0 | 0 | - | - | - | - |
| pipeline-input-step | 3 | 3 | 0 | 0 | - | - | - | - |
| pipeline-maven | 6 | 6 | 0 | 0 | - | - | - | - |
| pipeline-model-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| pipeline-reporter-by-redpen | 1 | 1 | 0 | 0 | - | - | - | - |
| pipeline-restful-api | 1 | 1 | 0 | 0 | - | - | - | - |
| pipeline-stage-view | 1 | 1 | 0 | 0 | - | - | - | - |
| pipeline-utility-steps | 2 | 2 | 0 | 0 | - | - | - | - |
| pippo-core | 3 | 3 | 0 | 0 | - | - | - | - |
| pippo-jaxb | 1 | 1 | 0 | 0 | - | - | - | - |
| plain-credentials | 1 | 1 | 0 | 0 | - | - | - | - |
| plantuml | 2 | 2 | 0 | 0 | - | - | - | - |
| plantuml-mit | 1 | 1 | 0 | 0 | - | - | - | - |
| platform | 1 | 1 | 0 | 0 | - | - | - | - |
| play | 4 | 4 | 0 | 0 | - | - | - | - |
| play_2.12 | 4 | 4 | 0 | 0 | - | - | - | - |
| play-autotest-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| play-services-basement | 1 | 1 | 0 | 0 | - | - | - | - |
| PlaySMS | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2020-8644/linux/vuls.py |
| play-ws_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| Plex Media Server | 4 | 4 | 0 | 4 | linux/windows | cli_version, registry_uninstall |  | python/CVE-2026-96652/linux/vuls.py |
| plexus-archiver | 2 | 2 | 0 | 0 | - | - | - | - |
| plexus-utils | 4 | 4 | 0 | 0 | - | - | - | - |
| pljava-public | 1 | 1 | 0 | 0 | - | - | - | - |
| plot | 2 | 2 | 0 | 0 | - | - | - | - |
| plugin-management-parent-pom | 1 | 1 | 0 | 0 | - | - | - | - |
| pluto-container | 1 | 1 | 0 | 0 | - | - | - | - |
| pluto-portal | 3 | 3 | 0 | 0 | - | - | - | - |
| pmd | 1 | 1 | 0 | 0 | - | - | - | - |
| pmd-core | 3 | 3 | 0 | 0 | - | - | - | - |
| Poetry | 1 | 1 | 0 | 0 | - | - | - | - |
| poi | 7 | 7 | 0 | 0 | - | - | - | - |
| poi-examples | 1 | 1 | 0 | 0 | - | - | - | - |
| poi-ooxml | 1 | 1 | 0 | 0 | - | - | - | - |
| poi-scratchpad | 1 | 1 | 0 | 0 | - | - | - | - |
| polaris-core | 2 | 2 | 0 | 0 | - | - | - | - |
| polaris-runtime-service | 2 | 2 | 0 | 0 | - | - | - | - |
| pollscm | 1 | 1 | 0 | 0 | - | - | - | - |
| pom | 1 | 1 | 0 | 0 | - | - | - | - |
| pom2config | 1 | 1 | 0 | 0 | - | - | - | - |
| pom-bio-formats | 2 | 2 | 0 | 0 | - | - | - | - |
| portal-impl | 1 | 1 | 0 | 0 | - | - | - | - |
| port-allocator | 1 | 1 | 0 | 0 | - | - | - | - |
| portal-service | 1 | 1 | 0 | 0 | - | - | - | - |
| portofino | 1 | 1 | 0 | 0 | - | - | - | - |
| portofino-core | 1 | 1 | 0 | 0 | - | - | - | - |
| postgresql | 14 | 14 | 0 | 0 | - | - | - | - |
| PostgreSQL JDBC Driver | 1 | 1 | 0 | 0 | - | - | - | - |
| powerjob | 8 | 8 | 0 | 0 | - | - | - | - |
| powerjob-common | 1 | 1 | 0 | 0 | - | - | - | - |
| powerjob-server-starter | 3 | 3 | 0 | 0 | - | - | - | - |
| powsybl-commons | 2 | 2 | 0 | 0 | - | - | - | - |
| powsybl-contingency-api | 1 | 1 | 0 | 0 | - | - | - | - |
| powsybl-math | 1 | 1 | 0 | 0 | - | - | - | - |
| praisonai | 3 | 3 | 0 | 2 | linux/windows | npm, pip |  | python/CVE-2026-34955/linux/vuls.py |
| PraisonAIagents | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2026-34938/linux/vuls.py |
| presto-server | 1 | 1 | 0 | 0 | - | - | - | - |
| priam | 1 | 1 | 0 | 0 | - | - | - | - |
| primefaces | 2 | 2 | 0 | 1 | linux/windows | wmic_cim |  | python/CVE-2017-1000486/linux/vuls.py |
| print-lib | 3 | 3 | 0 | 0 | - | - | - | - |
| proftpd | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2026-42167/linux/vuls.py |
| project | 5 | 5 | 0 | 0 | - | - | - | - |
| project-inheritance | 6 | 6 | 0 | 0 | - | - | - | - |
| ProjectSend | 1 | 1 | 0 | 1 | linux/windows | proc_cmdline_cwd, wmic_cim |  | python/CVE-2024-11680/linux/vuls.py |
| Prometheus | 1 | 0 | 1 | 0 | - | - | - | - |
| promoted-builds | 4 | 4 | 0 | 0 | - | - | - | - |
| promoted-builds-simple | 2 | 2 | 0 | 0 | - | - | - | - |
| protobuf-java | 5 | 5 | 0 | 0 | - | - | - | - |
| protocols-imap | 1 | 1 | 0 | 0 | - | - | - | - |
| Proton | 0 | 0 | 0 | 1 | linux | cli_version |  | python/CVE-2026-4746/linux/vuls.py |
| proton-j | 2 | 2 | 0 | 0 | - | - | - | - |
| protostream | 1 | 1 | 0 | 0 | - | - | - | - |
| proxmox | 4 | 4 | 0 | 0 | - | - | - | - |
| prqa-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| psi-probe-core | 2 | 2 | 0 | 0 | - | - | - | - |
| Pterodactyl Panel | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2025-49132/linux/vuls.py |
| publish-over-cifs | 1 | 1 | 0 | 0 | - | - | - | - |
| publish-over-ftp | 2 | 2 | 0 | 0 | - | - | - | - |
| publish-over-ssh | 5 | 5 | 0 | 0 | - | - | - | - |
| publish-to-bitbucket | 3 | 3 | 0 | 0 | - | - | - | - |
| pubnub | 1 | 1 | 0 | 0 | - | - | - | - |
| pulsar | 4 | 4 | 0 | 0 | - | - | - | - |
| pulsar-broker | 6 | 6 | 0 | 0 | - | - | - | - |
| pulsar-broker-auth-sasl | 1 | 1 | 0 | 0 | - | - | - | - |
| pulsar-client | 1 | 1 | 0 | 0 | - | - | - | - |
| pulsar-functions-worker | 4 | 4 | 0 | 0 | - | - | - | - |
| pulsar-io-kafka | 1 | 1 | 0 | 0 | - | - | - | - |
| pulsar-proxy | 1 | 1 | 0 | 0 | - | - | - | - |
| pulsar-websocket | 1 | 1 | 0 | 0 | - | - | - | - |
| puppet-enterprise-pipeline | 1 | 1 | 0 | 0 | - | - | - | - |
| pwauth | 1 | 1 | 0 | 0 | - | - | - | - |
| pyarrow | 1 | 1 | 0 | 0 | - | - | - | - |
| pyload-ng | 1 | 1 | 0 | 0 | - | - | - | - |
| python | 1 | 1 | 0 | 0 | - | - | - | - |
| Python apache airflow | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2023-22884/linux/vuls.py |
| Python apache-submarine | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2023-37924/linux/vuls.py |
| Python bentoml | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2025-27520/linux/vuls.py |
| Python h2o-ai | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2023-6016/linux/vuls.py |
| Python langchain | 0 | 0 | 0 | 6 | linux/windows | pip |  | python/CVE-2023-36281/linux/vuls.py |
| python-ldap | 1 | 1 | 0 | 0 | - | - | - | - |
| Python pgadmin4 | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2025-2945/linux/vuls.py |
| Python pyarrow | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2023-47248/linux/vuls.py |
| Python pyload-ng | 0 | 0 | 0 | 1 | linux/windows | pip |  | python/CVE-2023-0297/linux/vuls.py |
| qinglong | 1 | 1 | 0 | 0 | - | - | - | - |
| qinglong panel | 0 | 0 | 0 | 1 | linux |  |  | python/AVE-2026-10180/linux/vuls.py |
| Qlik Sense | 2 | 2 | 0 | 0 | - | - | - | - |
| Qlik Sense Enterprise for Windows | 0 | 0 | 0 | 2 | windows | registry_uninstall |  | python/CVE-2023-41265/windows/vuls.py |
| qmetry-for-jira-test-management | 2 | 2 | 0 | 0 | - | - | - | - |
| qmetry-test-management | 2 | 2 | 0 | 0 | - | - | - | - |
| qpid-broker | 4 | 4 | 0 | 0 | - | - | - | - |
| qpid-broker-plugins-amqp-0-8-protocol | 1 | 1 | 0 | 0 | - | - | - | - |
| qpid-client | 1 | 1 | 0 | 0 | - | - | - | - |
| qpid-jms-client | 1 | 1 | 0 | 0 | - | - | - | - |
| qpid-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| quality-gates | 1 | 1 | 0 | 0 | - | - | - | - |
| qualys-pc | 2 | 2 | 0 | 0 | - | - | - | - |
| qualys-was | 2 | 2 | 0 | 0 | - | - | - | - |
| quarkus-cache | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-core | 2 | 2 | 0 | 0 | - | - | - | - |
| quarkus-core-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-csrf-reactive | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-cxf | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-http-core | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-kubernetes-deployment | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-oidc | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-openapi-generator | 2 | 2 | 0 | 0 | - | - | - | - |
| quarkus-project | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-rest | 2 | 2 | 0 | 0 | - | - | - | - |
| quarkus-resteasy | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-resteasy-reactive-common | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-smallrye-graphql-client | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-vertx | 1 | 1 | 0 | 0 | - | - | - | - |
| quarkus-vertx-http | 3 | 3 | 0 | 0 | - | - | - | - |
| quarkus-vertx-http-deployment | 1 | 1 | 0 | 0 | - | - | - | - |
| quartz | 1 | 1 | 0 | 0 | - | - | - | - |
| quayio-trigger | 2 | 2 | 0 | 0 | - | - | - | - |
| querydsl-apt | 1 | 1 | 0 | 0 | - | - | - | - |
| queue-cleanup | 1 | 1 | 0 | 0 | - | - | - | - |
| RabbitMQ | 1 | 0 | 1 | 0 | - | - | - | - |
| rabbitmq-consumer | 2 | 2 | 0 | 0 | - | - | - | - |
| rabbitmq-jms | 1 | 1 | 0 | 0 | - | - | - | - |
| radargun | 1 | 1 | 0 | 0 | - | - | - | - |
| radiatorviewplugin | 1 | 1 | 0 | 0 | - | - | - | - |
| ragflow | 1 | 1 | 0 | 0 | - | - | - | - |
| Rails | 1 | 1 | 0 | 1 | linux/windows | proc_cmdline_cwd, wmic_cim |  | python/CVE-2019-5418/linux/vuls.py |
| random-string-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| ranger | 16 | 16 | 0 | 0 | - | - | - | - |
| ranger-hive-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| ranger-nifi-registry-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| ranger-plugins-common | 2 | 2 | 0 | 0 | - | - | - | - |
| rapiddeploy-jenkins | 4 | 4 | 0 | 0 | - | - | - | - |
| ratpack-core | 4 | 4 | 0 | 0 | - | - | - | - |
| ratpack-groovy | 1 | 1 | 0 | 0 | - | - | - | - |
| ratpack-session | 2 | 2 | 0 | 0 | - | - | - | - |
| rave-core | 1 | 1 | 0 | 0 | - | - | - | - |
| ray | 1 | 1 | 0 | 1 | linux/windows | pip |  | python/CVE-2025-62593/linux/vuls.py |
| rConfig | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2020-10221/linux/vuls.py |
| rdf4j | 1 | 1 | 0 | 0 | - | - | - | - |
| rdf4j-runtime | 1 | 1 | 0 | 0 | - | - | - | - |
| react-native-community>=4.8.0 | 1 | 1 | 0 | 0 | - | - | - | - |
| React Native Community CLI | 0 | 0 | 0 | 1 | linux/windows |  | package.json | python/CVE-2025-11953/linux/vuls.py |
| reactor-netty | 1 | 1 | 0 | 0 | - | - | - | - |
| reactor-netty-core | 1 | 1 | 0 | 0 | - | - | - | - |
| reactor-netty-http | 5 | 5 | 0 | 0 | - | - | - | - |
| React Server Components | 1 | 1 | 0 | 0 | - | - | - | - |
| readonly-parameters | 1 | 1 | 0 | 0 | - | - | - | - |
| rebuild | 2 | 2 | 0 | 0 | - | - | - | - |
| recipe | 3 | 3 | 0 | 0 | - | - | - | - |
| redgate-sql-ci | 2 | 2 | 0 | 0 | - | - | - | - |
| redhat-dependency-analytics | 1 | 1 | 0 | 0 | - | - | - | - |
| redis | 13 | 13 | 0 | 4 | linux/windows | cli_version |  | python/CNVD-2019-21763/linux/vuls.py |
| RedisBloom Count-Min Sketch RDB loading heap out-of-bounds write | 0 | 0 | 0 | 1 | linux/windows |  |  | python/CVE-2026-62356/linux/vuls.py |
| Redis Labs Redis | 5 | 5 | 0 | 0 | - | - | - | - |
| redisson | 1 | 1 | 0 | 0 | - | - | - | - |
| redshift-jdbc42 | 4 | 4 | 0 | 0 | - | - | - | - |
| Rejetto HTTP File Server | 2 | 2 | 0 | 0 | - | - | - | - |
| release | 2 | 2 | 0 | 0 | - | - | - | - |
| release.dxp.bom | 113 | 113 | 0 | 0 | - | - | - | - |
| release-helper | 2 | 2 | 0 | 0 | - | - | - | - |
| releasepom | 2 | 2 | 0 | 0 | - | - | - | - |
| release.portal.bom | 73 | 73 | 0 | 0 | - | - | - | - |
| relution-publisher | 3 | 3 | 0 | 0 | - | - | - | - |
| remote-jobs-view-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| repo | 1 | 1 | 0 | 0 | - | - | - | - |
| report-info | 1 | 1 | 0 | 0 | - | - | - | - |
| reportportal | 4 | 4 | 0 | 0 | - | - | - | - |
| reposilite-backend | 2 | 2 | 0 | 0 | - | - | - | - |
| repository | 2 | 2 | 0 | 0 | - | - | - | - |
| repository-connector | 6 | 6 | 0 | 0 | - | - | - | - |
| requests | 4 | 4 | 0 | 0 | - | - | - | - |
| resin | 4 | 4 | 0 | 0 | - | - | - | - |
| resource-disposer | 1 | 1 | 0 | 0 | - | - | - | - |
| restapi-rest-api | 1 | 1 | 0 | 0 | - | - | - | - |
| rest-api-to-miniprogram | 1 | 1 | 0 | 0 | - | - | - | - |
| resteasy-bom | 5 | 5 | 0 | 0 | - | - | - | - |
| resteasy-client | 7 | 7 | 0 | 0 | - | - | - | - |
| resteasy-core | 2 | 2 | 0 | 0 | - | - | - | - |
| resteasy-jaxb-provider | 1 | 1 | 0 | 0 | - | - | - | - |
| resteasy-jaxrs | 3 | 3 | 0 | 0 | - | - | - | - |
| resteasy-netty4-cdi | 1 | 1 | 0 | 0 | - | - | - | - |
| resteasy-reactive | 2 | 2 | 0 | 0 | - | - | - | - |
| resteasy-reactive-common | 1 | 1 | 0 | 0 | - | - | - | - |
| resteasy-yaml-provider | 1 | 1 | 0 | 0 | - | - | - | - |
| rest-list-parameter | 2 | 2 | 0 | 0 | - | - | - | - |
| rest-service | 1 | 1 | 0 | 0 | - | - | - | - |
| resty | 1 | 1 | 0 | 0 | - | - | - | - |
| rethinkdb | 1 | 1 | 0 | 1 | linux/windows |  |  | python/CVE-2026-24810/linux/vuls.py |
| retrofit | 2 | 2 | 0 | 0 | - | - | - | - |
| reverse-proxy-auth-plugin | 3 | 3 | 0 | 0 | - | - | - | - |
| rhino | 1 | 1 | 0 | 0 | - | - | - | - |
| rhnpush-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| richfaces | 2 | 2 | 0 | 1 | linux/windows | wmic_cim |  | python/CVE-2018-14667/linux/vuls.py |
| richfaces-core | 1 | 1 | 0 | 0 | - | - | - | - |
| rich-text-publisher-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| risenet-y9boot-support-platform-service | 1 | 1 | 0 | 0 | - | - | - | - |
| robocode.battle | 1 | 1 | 0 | 0 | - | - | - | - |
| robocode.core | 2 | 2 | 0 | 0 | - | - | - | - |
| robocode.host | 1 | 1 | 0 | 0 | - | - | - | - |
| robot | 1 | 1 | 0 | 0 | - | - | - | - |
| rocketchatnotifier | 3 | 3 | 0 | 0 | - | - | - | - |
| Apache RocketMQ | 2 | 2 | 0 | 0 | - | - | - | - |
| rocketmq-all | 1 | 1 | 0 | 0 | - | - | - | - |
| rocketmq-broker | 1 | 1 | 0 | 0 | - | - | - | - |
| role-strategy | 4 | 4 | 0 | 0 | - | - | - | - |
| ro.pippo:pippo-fastjson | 1 | 1 | 0 | 0 | - | - | - | - |
| roundcubemail | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2025-49113/linux/vuls.py |
| roundcube webmail | 9 | 9 | 0 | 8 | linux/windows |  |  | python/CVE-2020-12641/linux/vuls.py |
| rpc-sofa-boot-starter | 1 | 1 | 0 | 0 | - | - | - | - |
| rpmsign-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| rqm-plugin | 3 | 3 | 0 | 0 | - | - | - | - |
| rrod | 2 | 2 | 0 | 0 | - | - | - | - |
| Ruby | 1 | 1 | 0 | 0 | - | - | - | - |
| Ruiyou_Tianyi | 1 | 1 | 0 | 0 | - | - | - | - |
| runc | 1 | 1 | 0 | 0 | - | - | - | - |
| rundeck | 11 | 11 | 0 | 0 | - | - | - | - |
| rundeckapp | 1 | 1 | 0 | 0 | - | - | - | - |
| rundeck-core | 2 | 2 | 0 | 0 | - | - | - | - |
| ruoyi | 8 | 8 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2023-49371/linux/vuls.py |
| ruoyi-common | 1 | 1 | 0 | 0 | - | - | - | - |
| Rust | 1 | 1 | 0 | 0 | - | - | - | - |
| rustfs | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2025-68926/linux/vuls.py |
| s3 | 4 | 4 | 0 | 0 | - | - | - | - |
| s3explorer | 1 | 1 | 0 | 0 | - | - | - | - |
| s3proxy | 1 | 1 | 0 | 0 | - | - | - | - |
| sakai-kernel-impl | 2 | 2 | 0 | 0 | - | - | - | - |
| Salt | 1 | 1 | 0 | 1 | linux | cli_version, pip |  | python/CVE-2020-11652/linux/vuls.py |
| saltstack | 4 | 4 | 0 | 0 | - | - | - | - |
| samba | 5 | 5 | 0 | 2 | linux | dpkg |  | python/CVE-2026-4408/linux/vuls.py |
| sametime | 1 | 1 | 0 | 0 | - | - | - | - |
| saml | 3 | 3 | 0 | 0 | - | - | - | - |
| SandboxJS | 8 | 8 | 0 | 8 | linux/windows | npm |  | python/CVE-2026-23830/linux/vuls.py |
| sanselan | 2 | 2 | 0 | 0 | - | - | - | - |
| sap | 1 | 1 | 0 | 0 | - | - | - | - |
| SAP NetWeaver AS Java | 1 | 0 | 1 | 0 | - | - | - | - |
| SAP NetWeaver Visual Composer Metadata Uploader | 1 | 0 | 1 | 0 | - | - | - | - |
| sa-token-core | 2 | 2 | 0 | 0 | - | - | - | - |
| Satori | 1 | 1 | 0 | 1 | linux/windows |  | package.json | python/CVE-2026-94545/linux/vuls.py |
| saturn-console | 1 | 1 | 0 | 0 | - | - | - | - |
| sauce-ondemand | 1 | 1 | 0 | 0 | - | - | - | - |
| sbt | 1 | 1 | 0 | 0 | - | - | - | - |
| scala-compiler | 1 | 1 | 0 | 0 | - | - | - | - |
| scifio | 1 | 1 | 0 | 0 | - | - | - | - |
| scimono-server | 1 | 1 | 0 | 0 | - | - | - | - |
| scm-filter-jervis | 1 | 1 | 0 | 0 | - | - | - | - |
| scm-httpclient | 2 | 2 | 0 | 0 | - | - | - | - |
| scp | 2 | 2 | 0 | 0 | - | - | - | - |
| scram-common | 1 | 1 | 0 | 0 | - | - | - | - |
| screenrecorder | 1 | 1 | 0 | 0 | - | - | - | - |
| sctmexecutor | 1 | 1 | 0 | 0 | - | - | - | - |
| sdk-client | 1 | 1 | 0 | 0 | - | - | - | - |
| sdk-server | 1 | 1 | 0 | 0 | - | - | - | - |
| seacms | 1 | 1 | 0 | 1 | linux/windows | proc_cmdline_cwd |  | python/CVE-2024-29275/linux/vuls.py |
| sealed-env-core | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Seata | 1 | 1 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2024-22399/linux/vuls.py |
| seata-config-core | 2 | 2 | 0 | 0 | - | - | - | - |
| seata-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| seata-serializer-fury | 1 | 1 | 0 | 0 | - | - | - | - |
| seatunnel | 1 | 1 | 0 | 0 | - | - | - | - |
| seatunnel-engine-common | 1 | 1 | 0 | 0 | - | - | - | - |
| seatunnel-web | 1 | 1 | 0 | 0 | - | - | - | - |
| SecurEnvoy MFA | 1 | 0 | 1 | 0 | - | - | - | - |
| script-security | 28 | 28 | 0 | 0 | - | - | - | - |
| security-admin-web | 1 | 1 | 0 | 0 | - | - | - | - |
| security-inspector | 1 | 1 | 0 | 0 | - | - | - | - |
| seeyon_oa | 1 | 0 | 1 | 0 | - | - | - | - |
| selected-tests-executor | 2 | 2 | 0 | 0 | - | - | - | - |
| selection-tasks-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| selenium | 1 | 1 | 0 | 0 | - | - | - | - |
| selenium-grid | 1 | 1 | 0 | 0 | - | - | - | - |
| seleniumhtmlreport | 1 | 1 | 0 | 0 | - | - | - | - |
| semantic-versioning-plugin | 3 | 3 | 0 | 0 | - | - | - | - |
| sensedia-api-platform | 2 | 2 | 0 | 0 | - | - | - | - |
| Sentinel Dashboard | 1 | 0 | 1 | 0 | - | - | - | - |
| sentry | 1 | 1 | 0 | 0 | - | - | - | - |
| server | 1 | 1 | 0 | 0 | - | - | - | - |
| server-core | 1 | 1 | 0 | 0 | - | - | - | - |
| server-interface | 1 | 1 | 0 | 0 | - | - | - | - |
| service-api | 3 | 3 | 0 | 0 | - | - | - | - |
| service-fabric | 2 | 2 | 0 | 0 | - | - | - | - |
| servicenow-devops | 2 | 2 | 0 | 0 | - | - | - | - |
| sfc-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| shardingsphere | 6 | 5 | 1 | 0 | - | - | - | - |
| shared-library-version-override | 1 | 1 | 0 | 0 | - | - | - | - |
| shared-objects | 1 | 1 | 0 | 0 | - | - | - | - |
| shelve-project-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| shenyu | 3 | 3 | 0 | 0 | - | - | - | - |
| shenyu-admin | 2 | 2 | 0 | 0 | - | - | - | - |
| shenyu-common | 3 | 3 | 0 | 0 | - | - | - | - |
| shibboleth-identityprovider | 3 | 3 | 0 | 0 | - | - | - | - |
| shifu | 1 | 1 | 0 | 0 | - | - | - | - |
| shindig-php | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Shiro | 11 | 11 | 0 | 0 | - | - | - | - |
| shiro-all | 1 | 1 | 0 | 0 | - | - | - | - |
| shiro-core | 4 | 4 | 0 | 0 | - | - | - | - |
| shiro-root | 1 | 1 | 0 | 0 | - | - | - | - |
| shiro-spring | 1 | 1 | 0 | 0 | - | - | - | - |
| shiro-web | 1 | 1 | 0 | 0 | - | - | - | - |
| shopizer | 5 | 5 | 0 | 0 | - | - | - | - |
| shortcut-job | 1 | 1 | 0 | 0 | - | - | - | - |
| showdoc | 1 | 1 | 0 | 1 | linux/windows |  |  | python/AVE-2026-072206/linux/vuls.py |
| sidebar-link | 2 | 2 | 0 | 0 | - | - | - | - |
| sigstore-java | 2 | 2 | 0 | 0 | - | - | - | - |
| silverpeas-core | 6 | 6 | 0 | 0 | - | - | - | - |
| silverpeas-core-api | 2 | 2 | 0 | 0 | - | - | - | - |
| silverpeas-core-rs | 1 | 1 | 0 | 0 | - | - | - | - |
| silverpeas-core-war | 2 | 2 | 0 | 0 | - | - | - | - |
| silverpeas-core-web | 4 | 4 | 0 | 0 | - | - | - | - |
| simple-queue | 2 | 2 | 0 | 0 | - | - | - | - |
| simple-travis-runner | 1 | 1 | 0 | 0 | - | - | - | - |
| simple-xml | 1 | 1 | 0 | 0 | - | - | - | - |
| sinatra-chef-builder | 5 | 5 | 0 | 0 | - | - | - | - |
| sis-metadata | 1 | 1 | 0 | 0 | - | - | - | - |
| sitemonitor | 2 | 2 | 0 | 0 | - | - | - | - |
| skype-notifier | 1 | 1 | 0 | 0 | - | - | - | - |
| skytap | 2 | 2 | 0 | 0 | - | - | - | - |
| Apache Skywalking | 3 | 3 | 0 | 0 | - | - | - | - |
| slack | 2 | 2 | 0 | 0 | - | - | - | - |
| slack-uploader | 1 | 1 | 0 | 0 | - | - | - | - |
| slf4j-ext | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Sling | 1 | 1 | 0 | 0 | - | - | - | - |
| smack-core | 1 | 1 | 0 | 0 | - | - | - | - |
| smallrye-config | 1 | 1 | 0 | 0 | - | - | - | - |
| smallrye-fault-tolerance-core | 1 | 1 | 0 | 0 | - | - | - | - |
| smallrye-health-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| smalltest | 1 | 1 | 0 | 0 | - | - | - | - |
| SmarterMail | 3 | 3 | 0 | 0 | - | - | - | - |
| smartermail   (only for linux, windows install fail) | 0 | 0 | 0 | 3 | linux/windows |  |  | python/CVE-2025-52691/linux/vuls.py |
| sm-core-model | 1 | 1 | 0 | 0 | - | - | - | - |
| sms | 1 | 1 | 0 | 0 | - | - | - | - |
| snail-job | 2 | 2 | 0 | 0 | - | - | - | - |
| snakeyaml | 7 | 7 | 0 | 0 | - | - | - | - |
| snappy | 1 | 1 | 0 | 0 | - | - | - | - |
| snappy-java | 4 | 4 | 0 | 0 | - | - | - | - |
| snowflake-jdbc | 6 | 6 | 0 | 0 | - | - | - | - |
| snsnotify | 1 | 1 | 0 | 0 | - | - | - | - |
| soa-model-core | 1 | 1 | 0 | 0 | - | - | - | - |
| soap | 2 | 2 | 0 | 0 | - | - | - | - |
| soapui | 1 | 1 | 0 | 0 | - | - | - | - |
| soapui-pro-functional-testing | 4 | 4 | 0 | 0 | - | - | - | - |
| socket.io-client | 1 | 1 | 0 | 0 | - | - | - | - |
| sofy-ai | 1 | 1 | 0 | 0 | - | - | - | - |
| sojo | 1 | 1 | 0 | 0 | - | - | - | - |
| SolarWinds Orion | 1 | 0 | 1 | 0 | - | - | - | - |
| SolarWinds Serv-U FTP Server | 1 | 1 | 0 | 0 | - | - | - | - |
| Solarwinds Serv-U Web Client | 1 | 1 | 0 | 0 | - | - | - | - |
| solon | 2 | 2 | 0 | 0 | - | - | - | - |
| solon-faas-luffy | 1 | 1 | 0 | 0 | - | - | - | - |
| solon-view | 1 | 1 | 0 | 0 | - | - | - | - |
| solon-web-staticfiles | 1 | 1 | 0 | 0 | - | - | - | - |
| solr | 16 | 15 | 1 | 0 | - | - | - | - |
| solr-core | 21 | 21 | 0 | 0 | - | - | - | - |
| solr-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| solr-solrj | 1 | 1 | 0 | 0 | - | - | - | - |
| sonar | 2 | 2 | 0 | 0 | - | - | - | - |
| sonar-gerrit | 2 | 2 | 0 | 0 | - | - | - | - |
| sonargraph-integration | 2 | 2 | 0 | 0 | - | - | - | - |
| sonar-plugin-api | 1 | 1 | 0 | 0 | - | - | - | - |
| sonar-quality-gates | 1 | 1 | 0 | 0 | - | - | - | - |
| SonarQube | 1 | 0 | 1 | 0 | - | - | - | - |
| sonar-web | 1 | 1 | 0 | 0 | - | - | - | - |
| soot | 1 | 1 | 0 | 0 | - | - | - | - |
| sounds | 2 | 2 | 0 | 0 | - | - | - | - |
| sourcemonitor | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Spark | 5 | 4 | 1 | 0 | - | - | - | - |
| spark-core | 2 | 2 | 0 | 0 | - | - | - | - |
| spark-core_2.10 | 9 | 9 | 0 | 0 | - | - | - | - |
| spark-core_2.11 | 3 | 3 | 0 | 0 | - | - | - | - |
| spark-core_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| spark-network-common_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| speaks | 1 | 1 | 0 | 0 | - | - | - | - |
| splunk-devops | 1 | 1 | 0 | 0 | - | - | - | - |
| spoonscript | 1 | 1 | 0 | 0 | - | - | - | - |
| spotless-eclipse-cdt | 1 | 1 | 0 | 0 | - | - | - | - |
| spotless-maven-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| spray-json_2.10 | 3 | 3 | 0 | 0 | - | - | - | - |
| spring | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-ai-advisors-vector-store | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-ai-azure-cosmos-db-store | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-bedrock-converse | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-client-chat | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-mariadb-store | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-milvus-store | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-neo4j-store | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-pdf-document-reader | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-redis-store | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-transformers | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ai-vector-store | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-amqp | 4 | 4 | 0 | 0 | - | - | - | - |
| spring-batch-admin-manager | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-batch-core | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-beans | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-boot | 7 | 7 | 0 | 0 | - | - | - | - |
| spring-boot-actuator | 2 | 1 | 1 | 0 | - | - | - | - |
| spring-boot-actuator-logview | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-boot-admin-server | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-boot-autoconfigure | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-boot-cassandra | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-boot-devtools | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-boot-elasticsearch | 1 | 1 | 0 | 0 | - | - | - | - |
| spring boot gateway | 0 | 0 | 0 | 2 | linux/windows | jar_maps_fd |  | python/CVE-2025-41243/linux/vuls.py |
| spring-boot-loader | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-boot-rabbitmq | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-boot-starter-actuator | 2 | 2 | 0 | 0 | - | - | - | - |
| Spring Cloud | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-cloud-aws-sns | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-config-server | 6 | 6 | 0 | 0 | - | - | - | - |
| spring-cloud-contract-shade | 1 | 1 | 0 | 0 | - | - | - | - |
| Spring cloud function | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-function-context | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-gateway | 5 | 4 | 1 | 0 | - | - | - | - |
| spring-cloud-gateway-server | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-cloud-netflix | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-netflix-hystrix-dashboard | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-netflix-zuul | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-openfeign-core | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-sso-connector | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-cloud-task-dependencies | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-config | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-context | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-core | 13 | 13 | 0 | 0 | - | - | - | - |
| spring-credhub-core | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-data-commons | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-data-jpa | 3 | 3 | 0 | 0 | - | - | - | - |
| Spring Data MongoDB | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-data-rest-core | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-expression | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-flex | 1 | 1 | 0 | 0 | - | - | - | - |
| springfox-swagger-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| Spring Framework | 8 | 8 | 0 | 0 | - | - | - | - |
| Spring Framework autoconfigure | 1 | 1 | 0 | 0 | - | - | - | - |
| Spring Framework  spring-messaging | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-graphql | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-grpc | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-hateoas | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-integration-core | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-integration-ws | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-integration-zip | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-kafka | 3 | 3 | 0 | 0 | - | - | - | - |
| spring-ldap-core | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-messaging | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-module-core | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-oxm | 2 | 2 | 0 | 0 | - | - | - | - |
| Spring Security | 4 | 4 | 0 | 0 | - | - | - | - |
| spring-security-aspects | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-security-bom | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-security-cas | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-security-config | 4 | 4 | 0 | 0 | - | - | - | - |
| spring-security-core | 26 | 26 | 0 | 0 | - | - | - | - |
| spring-security-crypto | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-security-oauth | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-security-oauth2 | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-security-oauth2-authorization-server | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-security-oauth2-client | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-security-oauth2-jose | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-security-web | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-session-core | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-social-core | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-vault-core | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-web | 8 | 8 | 0 | 0 | - | - | - | - |
| spring-webflow | 2 | 2 | 0 | 0 | - | - | - | - |
| spring-webflux | 7 | 7 | 0 | 0 | - | - | - | - |
| spring-webmvc | 7 | 7 | 0 | 0 | - | - | - | - |
| spring-websocket | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-ws | 1 | 1 | 0 | 0 | - | - | - | - |
| spring-xsuaa | 1 | 1 | 0 | 0 | - | - | - | - |
| SQLite | 3 | 3 | 0 | 0 | - | - | - | - |
| sqlplus-script-runner | 1 | 1 | 0 | 0 | - | - | - | - |
| SQL Server Reporting Services ViewState deserialization RCE | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2020-0618/windows/vuls.py |
| squashtm-publisher | 1 | 1 | 0 | 0 | - | - | - | - |
| squashtm-publisher-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| sra-deploy | 1 | 1 | 0 | 0 | - | - | - | - |
| ssh | 4 | 4 | 0 | 0 | - | - | - | - |
| ssh2easy | 1 | 1 | 0 | 0 | - | - | - | - |
| ssh-agent | 2 | 2 | 0 | 0 | - | - | - | - |
| sshd-common | 3 | 3 | 0 | 0 | - | - | - | - |
| sshd-core | 1 | 1 | 0 | 0 | - | - | - | - |
| ssh-slaves | 1 | 1 | 0 | 0 | - | - | - | - |
| stackhammer | 1 | 1 | 0 | 0 | - | - | - | - |
| stanford-corenlp | 5 | 5 | 0 | 0 | - | - | - | - |
| stanford-parser | 1 | 1 | 0 | 0 | - | - | - | - |
| starkbank-ecdsa | 1 | 1 | 0 | 0 | - | - | - | - |
| starteam | 1 | 1 | 0 | 0 | - | - | - | - |
| stashbranchparameter | 2 | 2 | 0 | 0 | - | - | - | - |
| statistics-gatherer | 2 | 2 | 0 | 0 | - | - | - | - |
| storable-configs-plugin | 4 | 4 | 0 | 0 | - | - | - | - |
| storm | 4 | 4 | 0 | 0 | - | - | - | - |
| storm-client | 2 | 2 | 0 | 0 | - | - | - | - |
| storm-core | 6 | 6 | 0 | 0 | - | - | - | - |
| storm-kafka | 1 | 1 | 0 | 0 | - | - | - | - |
| storm-metrics-prometheus | 1 | 1 | 0 | 0 | - | - | - | - |
| storm-webapp | 1 | 1 | 0 | 0 | - | - | - | - |
| streamlit | 3 | 3 | 0 | 0 | - | - | - | - |
| streamlit reflected cross-site ing   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2023-27494/linux/vuls.py |
| streamlit reflected cross-site ing   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2023-27494/windows/vuls.py |
| streamlit static file path traversal   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2024-42474/linux/vuls.py |
| streamlit static file path traversal   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2024-42474/windows/vuls.py |
| streamlit UNC path SSRF on Windows   (Linux) | 0 | 0 | 0 | 1 | linux | pip |  | python/CVE-2026-33682/linux/vuls.py |
| streamlit UNC path SSRF on Windows   (Windows) | 0 | 0 | 0 | 1 | windows | pip |  | python/CVE-2026-33682/windows/vuls.py |
| streampark | 12 | 12 | 0 | 0 | - | - | - | - |
| streampark-common_2.11 | 1 | 1 | 0 | 0 | - | - | - | - |
| streampipes-parent | 6 | 6 | 0 | 0 | - | - | - | - |
| strimzi | 4 | 4 | 0 | 0 | - | - | - | - |
| structs | 1 | 1 | 0 | 0 | - | - | - | - |
| struts | 8 | 8 | 0 | 1 | linux/windows | jar_maps_fd, proc_cmdline_cwd | server.xml | python/CVE-2006-1547/linux/vuls.py |
| Apache Struts2 | 4 | 4 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2025-68493/linux/vuls.py |
| struts2-convention-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| struts2-core | 32 | 32 | 0 | 0 | - | - | - | - |
| struts2-dojo-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| struts2-parent | 3 | 3 | 0 | 0 | - | - | - | - |
| struts2-rest-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| struts-core | 5 | 5 | 0 | 0 | - | - | - | - |
| struts-extras | 1 | 1 | 0 | 0 | - | - | - | - |
| struts-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| struts-tiles | 1 | 1 | 0 | 0 | - | - | - | - |
| styx-api | 1 | 1 | 0 | 0 | - | - | - | - |
| subversion | 9 | 9 | 0 | 0 | - | - | - | - |
| submarine-commons-utils | 1 | 1 | 0 | 0 | - | - | - | - |
| submarine-server-core | 2 | 2 | 0 | 0 | - | - | - | - |
| sudo | 2 | 2 | 0 | 1 | linux |  |  | python/CVE-2025-32463/linux/vuls.py |
| SuiteCRM | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2024-36412/linux/vuls.py |
| sumologic-publisher | 2 | 2 | 0 | 0 | - | - | - | - |
| Superjson | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Superset | 3 | 3 | 0 | 0 | - | - | - | - |
| supportcandy | 1 | 1 | 0 | 0 | - | - | - | - |
| support-core | 5 | 5 | 0 | 0 | - | - | - | - |
| sureness-core | 1 | 1 | 0 | 0 | - | - | - | - |
| Suricata | 2 | 2 | 0 | 0 | - | - | - | - |
| suricata Linux | 0 | 0 | 0 | 2 | linux | cli_version |  | python/CVE-2026-94083/linux/vuls.py |
| suricata Windows | 0 | 0 | 0 | 2 | windows | cli_version |  | python/CVE-2026-94083/windows/vuls.py |
| svg-salamander | 1 | 1 | 0 | 0 | - | - | - | - |
| svn-partial-release-mgr | 3 | 3 | 0 | 0 | - | - | - | - |
| svn-release-mgr | 1 | 1 | 0 | 0 | - | - | - | - |
| Swagger | 1 | 0 | 1 | 0 | - | - | - | - |
| swagger-codegen | 4 | 4 | 0 | 0 | - | - | - | - |
| swagger-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| swamp | 2 | 2 | 0 | 0 | - | - | - | - |
| swarm | 3 | 3 | 0 | 0 | - | - | - | - |
| swarm-client | 1 | 1 | 0 | 0 | - | - | - | - |
| symphony | 1 | 1 | 0 | 0 | - | - | - | - |
| synapse-core | 1 | 1 | 0 | 0 | - | - | - | - |
| syncope | 3 | 3 | 0 | 0 | - | - | - | - |
| syncope-client-console | 1 | 1 | 0 | 0 | - | - | - | - |
| syncope-client-enduser | 1 | 1 | 0 | 0 | - | - | - | - |
| syncope-client-idrepo-common-ui | 2 | 2 | 0 | 0 | - | - | - | - |
| syncope-client-idrepo-console | 1 | 1 | 0 | 0 | - | - | - | - |
| syncope-core | 7 | 7 | 0 | 0 | - | - | - | - |
| syncope-core-spring | 1 | 1 | 0 | 0 | - | - | - | - |
| synopsys-coverity | 3 | 3 | 0 | 0 | - | - | - | - |
| synopsys-detect | 1 | 1 | 0 | 0 | - | - | - | - |
| syntax-markdown-commonmark12 | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache SystemDS | 1 | 1 | 0 | 0 | - | - | - | - |
| Systeminformation | 1 | 1 | 0 | 0 | - | - | - | - |
| taglibs-standard | 1 | 1 | 0 | 0 | - | - | - | - |
| tag-profiler | 2 | 2 | 0 | 0 | - | - | - | - |
| tanstack | 1 | 1 | 0 | 0 | - | - | - | - |
| TanStack npm supply-chain compromise | 0 | 0 | 0 | 1 | linux/windows | npm | package.json | python/CVE-2026-45321/linux/vuls.py |
| tap | 2 | 2 | 0 | 0 | - | - | - | - |
| Apache Tapestry | 3 | 3 | 0 | 0 | - | - | - | - |
| tapestry-core | 6 | 6 | 0 | 0 | - | - | - | - |
| tapestry-project | 1 | 1 | 0 | 0 | - | - | - | - |
| tautulli | 1 | 1 | 0 | 1 | linux/windows | registry_uninstall |  | python/CVE-2026-28505/linux/vuls.py |
| TeamCity | 4 | 4 | 0 | 0 | - | - | - | - |
| teamconcert | 4 | 4 | 0 | 0 | - | - | - | - |
| teams-webhook-trigger | 1 | 1 | 0 | 0 | - | - | - | - |
| team-views | 1 | 1 | 0 | 0 | - | - | - | - |
| tech.powerjob:powerjob-common | 1 | 1 | 0 | 0 | - | - | - | - |
| telegrambot | 1 | 1 | 0 | 0 | - | - | - | - |
| Telerik Report Server | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2024-1800/linux/vuls.py |
| template-workflows | 1 | 1 | 0 | 0 | - | - | - | - |
| templating-engine | 2 | 2 | 0 | 0 | - | - | - | - |
| Tencent 企业微信 | 1 | 0 | 1 | 0 | - | - | - | - |
| terasoluna-gfw-common | 1 | 1 | 0 | 0 | - | - | - | - |
| testcomplete | 3 | 3 | 0 | 0 | - | - | - | - |
| testfairy | 1 | 1 | 0 | 0 | - | - | - | - |
| testlink | 2 | 2 | 0 | 0 | - | - | - | - |
| testng | 1 | 1 | 0 | 0 | - | - | - | - |
| testng-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| testquality-updater | 3 | 3 | 0 | 0 | - | - | - | - |
| test-results-aggregator | 2 | 2 | 0 | 0 | - | - | - | - |
| testsigma | 1 | 1 | 0 | 0 | - | - | - | - |
| tfs | 4 | 4 | 0 | 0 | - | - | - | - |
| the-events-calendar | 1 | 1 | 0 | 0 | - | - | - | - |
| themis | 2 | 2 | 0 | 0 | - | - | - | - |
| thenify | 1 | 1 | 0 | 0 | - | - | - | - |
| thingsboard | 2 | 2 | 0 | 0 | - | - | - | - |
| ThinkCMF | 1 | 0 | 1 | 0 | - | - | - | - |
| thinkphp | 8 | 7 | 1 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2019-9082/linux/vuls.py |
| threadfix | 2 | 2 | 0 | 0 | - | - | - | - |
| thycotic-devops-secrets-vault | 1 | 1 | 0 | 0 | - | - | - | - |
| thycotic-secret-server | 1 | 1 | 0 | 0 | - | - | - | - |
| thymeleaf | 3 | 3 | 0 | 0 | - | - | - | - |
| thymeleaf-spring5 | 1 | 1 | 0 | 0 | - | - | - | - |
| tics | 1 | 1 | 0 | 0 | - | - | - | - |
| tika | 6 | 6 | 0 | 0 | - | - | - | - |
| tika-core | 13 | 13 | 0 | 0 | - | - | - | - |
| tika-parser-pdf-module | 1 | 1 | 0 | 0 | - | - | - | - |
| tika-parsers | 3 | 3 | 0 | 0 | - | - | - | - |
| tika-server | 1 | 1 | 0 | 0 | - | - | - | - |
| tiles-core | 1 | 1 | 0 | 0 | - | - | - | - |
| time-clock | 1 | 1 | 0 | 0 | - | - | - | - |
| timestamper | 1 | 1 | 0 | 0 | - | - | - | - |
| tinfoil-scan | 1 | 1 | 0 | 0 | - | - | - | - |
| tink | 1 | 1 | 0 | 0 | - | - | - | - |
| todd_miller | 1 | 1 | 0 | 0 | - | - | - | - |
| togglz-console | 1 | 1 | 0 | 0 | - | - | - | - |
| token-macro | 2 | 2 | 0 | 0 | - | - | - | - |
| tomcat | 146 | 146 | 0 | 0 | - | - | - | - |
| tomcat-catalina | 5 | 5 | 0 | 0 | - | - | - | - |
| tomcat-coyote | 4 | 4 | 0 | 0 | - | - | - | - |
| tomcat-coyote-ffm | 1 | 1 | 0 | 0 | - | - | - | - |
| tomcat-embed-core | 56 | 56 | 0 | 0 | - | - | - | - |
| tomcat-embed-jasper | 2 | 2 | 0 | 0 | - | - | - | - |
| tomcat-embed-websocket | 1 | 1 | 0 | 0 | - | - | - | - |
| tomcat-juli | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Tomcat Missing Encryption of Sensitive Data in Apache Tomcat due to the fix for CVE-2026-29146 allowing the bypass of the EncryptInterceptor. This issue affects Apache Tomcat: 11.0.20, 10.1.53, 9.0.116. Users are recommended to upgrade to 11.0.21, 10.1.54 or 9.0.117, which fix the issue. | 0 | 0 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2026-34486/linux/vuls.py |
| Apache Tomcat Relative Path Traversal in Apache Tomcat. The fix for bug 60013 introduced a regression where the rewritten URL was normalized before it was decoded. This allows attackers to manipulate request URIs to bypass security constraints including protection for /WEB-INF/ and /META-INF/. If PUT requests are enabled, malicious files can be uploaded leading to RCE. | 0 | 0 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2025-55752/linux/vuls.py |
| Apache Tomcat Remote code execution is possible with Apache Tomcat before 6.0.48, 7.x before 7.0.73, 8.x before 8.0.39, 8.5.x before 8.5.7, and 9.x before 9.0.0.M12 if JmxRemoteLifecycleListener is used and an attacker can reach JMX ports. | 0 | 0 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2016-8735/linux/vuls.py |
| tomcat-servlet-api | 1 | 1 | 0 | 0 | - | - | - | - |
| tomcat-util | 3 | 3 | 0 | 0 | - | - | - | - |
| tomee | 1 | 1 | 0 | 0 | - | - | - | - |
| tomee-webapp | 1 | 1 | 0 | 0 | - | - | - | - |
| Tongda2000 SQL | 1 | 1 | 0 | 0 | - | - | - | - |
| TongDA_OA | 1 | 0 | 1 | 0 | - | - | - | - |
| torch | 1 | 1 | 0 | 0 | - | - | - | - |
| torrentpier | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2024-1651/linux/vuls.py |
| trac | 1 | 1 | 0 | 0 | - | - | - | - |
| trac-publisher-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Traffic Serve | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache Traffic Server | 2 | 2 | 0 | 0 | - | - | - | - |
| transfer-data-plane | 1 | 1 | 0 | 0 | - | - | - | - |
| translation | 1 | 1 | 0 | 0 | - | - | - | - |
| trinidad | 1 | 1 | 0 | 0 | - | - | - | - |
| trino-iceberg | 1 | 1 | 0 | 0 | - | - | - | - |
| truebooker-appointment-booking | 1 | 1 | 0 | 0 | - | - | - | - |
| trueconf | 1 | 1 | 0 | 1 | windows |  |  | python/CVE-2026-3502/windows/vuls.py |
| tubemq-core | 1 | 1 | 0 | 0 | - | - | - | - |
| tuleap-git-branch-source | 1 | 1 | 0 | 0 | - | - | - | - |
| tuleap-oauth | 1 | 1 | 0 | 0 | - | - | - | - |
| twitter | 1 | 1 | 0 | 0 | - | - | - | - |
| twitter-server_2.12 | 1 | 1 | 0 | 0 | - | - | - | - |
| uberfire-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| ucum | 1 | 1 | 0 | 0 | - | - | - | - |
| uflo-core | 1 | 1 | 0 | 0 | - | - | - | - |
| uima-ducc-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| uima-ducc-web | 1 | 1 | 0 | 0 | - | - | - | - |
| uimafit-core | 1 | 1 | 0 | 0 | - | - | - | - |
| uimaj | 1 | 1 | 0 | 0 | - | - | - | - |
| uimaj-core | 1 | 1 | 0 | 0 | - | - | - | - |
| ultimate-member | 1 | 1 | 0 | 0 | - | - | - | - |
| unbound | 3 | 3 | 0 | 0 | - | - | - | - |
| unbound DNSSEC validator DNSKEY digest buffer overflow | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-81642/linux/vuls.py |
| unbound heap buffer overflow (CNAME synthesis max TTL rewrite) | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-82717/linux/vuls.py |
| unboundid-ldapsdk | 1 | 1 | 0 | 0 | - | - | - | - |
| unbound RRSet canonicalisation heap buffer overflow | 0 | 0 | 0 | 1 | linux |  |  | python/CVE-2026-81634/linux/vuls.py |
| undertow-core | 39 | 39 | 0 | 0 | - | - | - | - |
| undertow-parent | 4 | 4 | 0 | 0 | - | - | - | - |
| undertow-servlet | 1 | 1 | 0 | 0 | - | - | - | - |
| unitycatalog-server | 1 | 1 | 0 | 0 | - | - | - | - |
| uno-choice | 5 | 5 | 0 | 0 | - | - | - | - |
| unomi | 3 | 3 | 0 | 0 | - | - | - | - |
| UnRAR | 1 | 1 | 0 | 1 | linux | cli_version, dpkg |  | python/CVE-2022-30333/linux/vuls.py |
| unsafe-accessor | 1 | 1 | 0 | 0 | - | - | - | - |
| update-center2 | 2 | 2 | 0 | 0 | - | - | - | - |
| upload-pgyer | 1 | 1 | 0 | 0 | - | - | - | - |
| ureport2-console | 2 | 2 | 0 | 0 | - | - | - | - |
| ureport2-core | 4 | 4 | 0 | 0 | - | - | - | - |
| uri | 1 | 1 | 0 | 0 | - | - | - | - |
| urltrigger | 2 | 2 | 0 | 0 | - | - | - | - |
| usemango-runner | 1 | 1 | 0 | 0 | - | - | - | - |
| user1st-utester | 1 | 1 | 0 | 0 | - | - | - | - |
| v2 | 1 | 1 | 0 | 0 | - | - | - | - |
| vaadin | 2 | 2 | 0 | 0 | - | - | - | - |
| vaadin-bom | 9 | 9 | 0 | 0 | - | - | - | - |
| vaadin-checkbox-flow | 1 | 1 | 0 | 0 | - | - | - | - |
| vaadin-compatibility-server | 1 | 1 | 0 | 0 | - | - | - | - |
| vaadin-server | 2 | 2 | 0 | 0 | - | - | - | - |
| vaddy-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| valgrind | 2 | 2 | 0 | 0 | - | - | - | - |
| validating-email-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| validating-string-parameter | 1 | 1 | 0 | 0 | - | - | - | - |
| validator | 1 | 1 | 0 | 0 | - | - | - | - |
| vault-scm-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| vboxwrapper | 1 | 1 | 0 | 0 | - | - | - | - |
| Veeam Backup & Replication | 1 | 0 | 1 | 0 | - | - | - | - |
| Apache Velocity | 2 | 2 | 0 | 0 | - | - | - | - |
| venice | 1 | 1 | 0 | 0 | - | - | - | - |
| veracode-scan | 2 | 2 | 0 | 0 | - | - | - | - |
| veracode-scanner | 1 | 1 | 0 | 0 | - | - | - | - |
| vertx-core | 7 | 7 | 0 | 0 | - | - | - | - |
| vertx-grpc-client | 1 | 1 | 0 | 0 | - | - | - | - |
| vertx-stomp | 1 | 1 | 0 | 0 | - | - | - | - |
| vertx-web | 7 | 7 | 0 | 0 | - | - | - | - |
| vet | 1 | 1 | 0 | 0 | - | - | - | - |
| vfsjfilechooser2 | 1 | 1 | 0 | 0 | - | - | - | - |
| view26 | 2 | 2 | 0 | 0 | - | - | - | - |
| view-cloner | 1 | 1 | 0 | 0 | - | - | - | - |
| viewer-core | 4 | 4 | 0 | 0 | - | - | - | - |
| Vim | 1 | 1 | 0 | 1 | linux | rpm |  | python/CVE-2026-34714/linux/vuls.py |
| violation-comments-to-gitlab | 2 | 2 | 0 | 0 | - | - | - | - |
| violations | 2 | 2 | 0 | 0 | - | - | - | - |
| visualexpert | 1 | 1 | 0 | 0 | - | - | - | - |
| visualworks-store | 1 | 1 | 0 | 0 | - | - | - | - |
| vite | 3 | 3 | 0 | 2 | linux/windows | npm, proc_cmdline_cwd |  | python/CVE-2025-30208/linux/vuls.py |
| Vite dev server WebSocket | 0 | 0 | 0 | 1 | linux/windows | npm, proc_cmdline_cwd, wmic_cim |  | python/CVE-2026-39363/linux/vuls.py |
| vitro-project | 1 | 1 | 0 | 0 | - | - | - | - |
| vlife-base | 1 | 1 | 0 | 0 | - | - | - | - |
| vllm | 47 | 47 | 0 | 0 | - | - | - | - |
| vm2 | 2 | 2 | 0 | 2 | linux/windows | npm | 检查package.json中的vm2依赖版本 | python/CVE-2026-22709/linux/vuls.py |
| vmanager-plugin | 5 | 5 | 0 | 0 | - | - | - | - |
| VMware ESXi | 1 | 1 | 0 | 0 | - | - | - | - |
| Vmware Spring Framework | 1 | 1 | 0 | 0 | - | - | - | - |
| VMware Tanzu Spring Framework | 1 | 1 | 0 | 0 | - | - | - | - |
| VMware vCenter | 2 | 1 | 1 | 0 | - | - | - | - |
| vmware-vrealize-automation-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| vmware-vrealize-codestream | 1 | 1 | 0 | 0 | - | - | - | - |
| vmware-vrealize-orchestrator | 2 | 2 | 0 | 0 | - | - | - | - |
| vncrecorder | 2 | 2 | 0 | 0 | - | - | - | - |
| vncviewer | 1 | 1 | 0 | 0 | - | - | - | - |
| vs-code-metrics | 1 | 1 | 0 | 0 | - | - | - | - |
| vsphere-cloud | 3 | 3 | 0 | 0 | - | - | - | - |
| vsts-cd | 1 | 1 | 0 | 0 | - | - | - | - |
| vuetify | 1 | 1 | 0 | 0 | - | - | - | - |
| walti | 1 | 1 | 0 | 0 | - | - | - | - |
| wangmarket | 1 | 1 | 0 | 0 | - | - | - | - |
| warm-flow-plugin-modes-sb | 1 | 1 | 0 | 0 | - | - | - | - |
| warnings | 3 | 3 | 0 | 0 | - | - | - | - |
| warnings-ng | 7 | 7 | 0 | 0 | - | - | - | - |
| warrior | 1 | 1 | 0 | 0 | - | - | - | - |
| wazuh | 1 | 1 | 0 | 0 | - | - | - | - |
| wbce_cms | 1 | 1 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2023-39796/linux/vuls.py |
| wbce cms   (Windows ) | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2023-39796/windows/vuls.py |
| Weaver E-office | 6 | 6 | 0 | 0 | - | - | - | - |
| web | 2 | 2 | 0 | 0 | - | - | - | - |
| webapi | 1 | 1 | 0 | 0 | - | - | - | - |
| webauthn4j-spring-security-core | 1 | 1 | 0 | 0 | - | - | - | - |
| web-client | 2 | 2 | 0 | 0 | - | - | - | - |
| web-core | 1 | 1 | 0 | 0 | - | - | - | - |
| web-directory-free | 1 | 1 | 0 | 0 | - | - | - | - |
| webdrivermanager | 1 | 1 | 0 | 0 | - | - | - | - |
| WebLogic | 16 | 15 | 1 | 3 | linux/windows | jar_maps_fd |  | python/CVE-2017-3506/linux/vuls.py |
| weblogic-deployer-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| WebLogic Server | 6 | 5 | 1 | 0 | - | - | - | - |
| webmagic-core | 1 | 1 | 0 | 0 | - | - | - | - |
| Webmin | 4 | 4 | 0 | 0 | - | - | - | - |
| WebSphere Application Server | 2 | 2 | 0 | 0 | - | - | - | - |
| websphere-deployer | 5 | 5 | 0 | 0 | - | - | - | - |
| WebSphere SOAP Connector | 1 | 0 | 1 | 0 | - | - | - | - |
| weibo | 1 | 1 | 0 | 0 | - | - | - | - |
| weixin4j-base | 1 | 1 | 0 | 0 | - | - | - | - |
| weixin-java-common | 1 | 1 | 0 | 0 | - | - | - | - |
| weld-core-bom | 1 | 1 | 0 | 0 | - | - | - | - |
| wfmanager | 1 | 1 | 0 | 0 | - | - | - | - |
| WhatsUp Gold | 1 | 1 | 0 | 0 | - | - | - | - |
| whitesource | 1 | 1 | 0 | 0 | - | - | - | - |
| WHM | 1 | 1 | 0 | 0 | - | - | - | - |
| wicket | 1 | 1 | 0 | 0 | - | - | - | - |
| wicket-auth-roles | 1 | 1 | 0 | 0 | - | - | - | - |
| wicket-core | 8 | 8 | 0 | 0 | - | - | - | - |
| wicket-jquery-ui-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| wicket-parent | 2 | 2 | 0 | 0 | - | - | - | - |
| wicket-util | 1 | 1 | 0 | 0 | - | - | - | - |
| widoco | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly | 3 | 3 | 0 | 0 | - | - | - | - |
| wildfly-controller | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-core-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-deployer | 2 | 2 | 0 | 0 | - | - | - | - |
| wildfly-dist | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-domain-http | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-elytron | 5 | 5 | 0 | 0 | - | - | - | - |
| wildfly-elytron-http-oidc | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-elytron-integration | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-elytron-realm-token | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-host-controller | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-metrics | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-openssl-natives-parent | 1 | 1 | 0 | 0 | - | - | - | - |
| wildfly-parent | 6 | 6 | 0 | 0 | - | - | - | - |
| wildfly-server | 3 | 3 | 0 | 0 | - | - | - | - |
| wildfly-undertow | 5 | 5 | 0 | 0 | - | - | - | - |
| windocks-start-container | 2 | 2 | 0 | 0 | - | - | - | - |
| Windows | 14 | 14 | 0 | 0 | - | - | - | - |
| windows_appx | 1 | 1 | 0 | 0 | - | - | - | - |
| Windows authentication request handling elevation of privilege | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2019-0543/windows/vuls.py |
| Windows COM Aggregate Marshaler | 1 | 1 | 0 | 0 | - | - | - | - |
| Windows COM Aggregate Marshaler elevation of privilege | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2017-0213/windows/vuls.py |
| windows_directx | 2 | 2 | 0 | 0 | - | - | - | - |
| Windows Internet Shortcut Files security feature bypass | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2024-21412/windows/vuls.py |
| windows_mmc | 1 | 1 | 0 | 0 | - | - | - | - |
| windows_msdt | 1 | 1 | 0 | 0 | - | - | - | - |
| windows_netlogon | 1 | 1 | 0 | 0 | - | - | - | - |
| windows_print_spooler | 1 | 1 | 0 | 0 | - | - | - | - |
| Windows Server | 1 | 1 | 0 | 0 | - | - | - | - |
| Windows Server 2025 | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2025-60710/windows/vuls.py |
| Windows Server WSUS remote code execution | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2025-59287/windows/vuls.py |
| windows-slaves | 2 | 2 | 0 | 0 | - | - | - | - |
| Windows SMB | 1 | 1 | 0 | 0 | - | - | - | - |
| Windows SMB client improper access control privilege escalation | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2025-33073/windows/vuls.py |
| Windows SMBv1 | 0 | 0 | 0 | 6 | windows |  |  | python/CVE-2017-0143/windows/vuls.py |
| windows_task_scheduler | 1 | 1 | 0 | 0 | - | - | - | - |
| Windows WebDAV | 1 | 1 | 0 | 0 | - | - | - | - |
| Windows WebDAV Internet Shortcut file remote code execution | 0 | 0 | 0 | 1 | windows |  |  | python/CVE-2025-33053/windows/vuls.py |
| windows_win32k | 2 | 2 | 0 | 0 | - | - | - | - |
| Wing FTP Server | 2 | 2 | 0 | 0 | - | - | - | - |
| Wingftp Server   , only for linux system | 0 | 0 | 0 | 2 | linux | proc_cmdline_cwd |  | python/CVE-2025-47812/linux/vuls.py |
| WireGuard Easy | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2026-63089/linux/vuls.py |
| wiremock-jre8 | 1 | 1 | 0 | 0 | - | - | - | - |
| wiremock-webhooks-extension | 1 | 1 | 0 | 0 | - | - | - | - |
| wire-runtime | 2 | 2 | 0 | 0 | - | - | - | - |
| wix-embedded-mysql | 1 | 1 | 0 | 0 | - | - | - | - |
| wonder | 1 | 1 | 0 | 0 | - | - | - | - |
| woodstox-core | 1 | 1 | 0 | 0 | - | - | - | - |
| woo-inquiry | 1 | 1 | 0 | 0 | - | - | - | - |
| WordPress | 4 | 4 | 0 | 5 | linux | proc_cmdline_cwd |  | python/AVE-2026-080658/linux/vuls.py |
| WordPress core | 1 | 0 | 1 | 0 | - | - | - | - |
| WordPress Plugin | 1 | 1 | 0 | 33 | linux/windows | jar_maps_fd, proc_cmdline_cwd |  | python/CVE-2023-0630/linux/vuls.py |
| workflow-cps | 12 | 12 | 0 | 0 | - | - | - | - |
| workflow-cps-global-lib | 8 | 8 | 0 | 0 | - | - | - | - |
| workflow-durable-task-step | 1 | 1 | 0 | 0 | - | - | - | - |
| workflow-job | 1 | 1 | 0 | 0 | - | - | - | - |
| workflow-multibranch | 2 | 2 | 0 | 0 | - | - | - | - |
| workflow-remote-loader | 1 | 1 | 0 | 0 | - | - | - | - |
| workflow-support | 2 | 2 | 0 | 0 | - | - | - | - |
| wp-advanced-search | 1 | 1 | 0 | 0 | - | - | - | - |
| wp-automatic | 1 | 1 | 0 | 0 | - | - | - | - |
| wp-file-upload | 1 | 1 | 0 | 0 | - | - | - | - |
| wp-query-console | 1 | 1 | 0 | 0 | - | - | - | - |
| wp-recall | 1 | 1 | 0 | 0 | - | - | - | - |
| wp-seopress | 1 | 1 | 0 | 0 | - | - | - | - |
| wp-slimstat | 1 | 1 | 0 | 0 | - | - | - | - |
| WPS Office OLE | 1 | 1 | 0 | 0 | - | - | - | - |
| wpstickybar-sticky-bar-sticky-header | 1 | 1 | 0 | 0 | - | - | - | - |
| ws-execution-manager | 2 | 2 | 0 | 0 | - | - | - | - |
| WSO2 | 1 | 1 | 0 | 0 | - | - | - | - |
| wso2am | 1 | 1 | 0 | 0 | - | - | - | - |
| WSO2 API Manager | 1 | 1 | 0 | 0 | - | - | - | - |
| WSO2 API Manager JWT algorithm confusion path traversal | 0 | 0 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2026-5430/linux/vuls.py |
| wso2id-oauth | 5 | 5 | 0 | 0 | - | - | - | - |
| WSO2 multiple products unrestricted file upload RCE | 0 | 0 | 0 | 1 | linux | proc_cmdline_cwd |  | python/CVE-2022-29464/linux/vuls.py |
| wss4j | 4 | 4 | 0 | 0 | - | - | - | - |
| WukongCRM | 1 | 1 | 0 | 1 | linux/windows | jar_maps_fd |  | python/CVE-2024-23052/linux/vuls.py |
| wxpay-sdk | 1 | 1 | 0 | 0 | - | - | - | - |
| xalan | 3 | 3 | 0 | 0 | - | - | - | - |
| xcode-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| xercesimpl | 5 | 5 | 0 | 0 | - | - | - | - |
| xfire-core | 1 | 1 | 0 | 0 | - | - | - | - |
| xfpanel | 1 | 1 | 0 | 0 | - | - | - | - |
| xframium | 1 | 1 | 0 | 0 | - | - | - | - |
| xgrammar | 1 | 1 | 0 | 0 | - | - | - | - |
| xlrelease-plugin | 3 | 3 | 0 | 0 | - | - | - | - |
| xlsx | 3 | 3 | 0 | 0 | - | - | - | - |
| xlsx-streamer | 1 | 1 | 0 | 0 | - | - | - | - |
| xltestview-plugin | 2 | 2 | 0 | 0 | - | - | - | - |
| xmlbeans | 1 | 1 | 0 | 0 | - | - | - | - |
| Apache XML Graphics Batik | 1 | 1 | 0 | 0 | - | - | - | - |
| xmlgraphics-commons | 1 | 1 | 0 | 0 | - | - | - | - |
| xmlrpc | 3 | 3 | 0 | 0 | - | - | - | - |
| xmlrpc-common | 1 | 1 | 0 | 0 | - | - | - | - |
| xmlsec | 8 | 8 | 0 | 0 | - | - | - | - |
| xmlunit-core | 1 | 1 | 0 | 0 | - | - | - | - |
| xmpcore | 1 | 1 | 0 | 0 | - | - | - | - |
| xmppserver | 5 | 5 | 0 | 0 | - | - | - | - |
| xnio-all | 1 | 1 | 0 | 0 | - | - | - | - |
| xnio-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xnio-nio | 1 | 1 | 0 | 0 | - | - | - | - |
| xooa | 2 | 2 | 0 | 0 | - | - | - | - |
| x-pack | 1 | 1 | 0 | 0 | - | - | - | - |
| x-pack-core | 1 | 1 | 0 | 0 | - | - | - | - |
| x-pack-security | 1 | 1 | 0 | 0 | - | - | - | - |
| xpath-config-viewer | 3 | 3 | 0 | 0 | - | - | - | - |
| xpdev | 1 | 1 | 0 | 0 | - | - | - | - |
| xray-connector | 2 | 2 | 0 | 0 | - | - | - | - |
| xstream | 37 | 37 | 0 | 0 | - | - | - | - |
| xunit | 1 | 1 | 0 | 0 | - | - | - | - |
| XWiki | 1 | 1 | 0 | 2 | linux |  |  | python/CVE-2025-24893/linux/vuls.py |
| xwiki-application-administration | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-application-admintools | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-application-tag | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-commons | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-commons-classloader-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-commons-core | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-commons-velocity | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-commons-xml | 6 | 6 | 0 | 0 | - | - | - | - |
| xwiki-core-rendering-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-core-rendering-macro-footnotes | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-core-rendering-macro-rss | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-core-rest-server | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform | 3 | 3 | 0 | 0 | - | - | - | - |
| xwiki-platform-administration | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-administration-ui | 8 | 8 | 0 | 0 | - | - | - | - |
| xwiki-platform-annotation-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-appwithinminutes | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-appwithinminutes-ui | 4 | 4 | 0 | 0 | - | - | - | - |
| xwiki-platform-attachment-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-attachment-ui | 4 | 4 | 0 | 0 | - | - | - | - |
| xwiki-platform-component-wiki | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-crypto | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-diff-xml | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-display-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-distribution-war | 5 | 5 | 0 | 0 | - | - | - | - |
| xwiki-platform-export-pdf-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-filter-ui | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-flamingo | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-flamingo-skin-resources | 5 | 5 | 0 | 0 | - | - | - | - |
| xwiki-platform-flamingo-theme-ui | 4 | 4 | 0 | 0 | - | - | - | - |
| xwiki-platform-help-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-icon-default | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-icon-ui | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-index-tree-macro | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-index-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-invitation-ui | 3 | 3 | 0 | 0 | - | - | - | - |
| xwiki-platform-legacy-notification-activitymacro | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-legacy-oldcore | 5 | 5 | 0 | 0 | - | - | - | - |
| xwiki-platform-lesscss-script | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-like-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-livedata-macro | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-livetable-ui | 5 | 5 | 0 | 0 | - | - | - | - |
| xwiki-platform-localization-source-wiki | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-logging-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-mail-send-default | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-mentions-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-menu | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-menu-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-messagestream | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-notifications-notifiers-default | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-notifications-ui | 4 | 4 | 0 | 0 | - | - | - | - |
| xwiki-platform-office-importer | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-office-viewer | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-oldcore | 39 | 39 | 0 | 0 | - | - | - | - |
| xwiki-platform-panels-ui | 3 | 3 | 0 | 0 | - | - | - | - |
| xwiki-platform-ratings-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-realtime-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-realtime-wysiwyg-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-refactoring-default | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-rendering-async-macro | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-rendering-macro-cache | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-rendering-macro-context | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-rendering-macro-include | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-rendering-parser | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-rendering-wikimacro-store | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-rendering-xwiki | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-repository-server-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-rest-server | 10 | 10 | 0 | 0 | - | - | - | - |
| xwiki-platform-scheduler-ui | 4 | 4 | 0 | 0 | - | - | - | - |
| xwiki-platform-search-solr-api | 3 | 3 | 0 | 0 | - | - | - | - |
| xwiki-platform-search-solr-query | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-search-ui | 3 | 3 | 0 | 0 | - | - | - | - |
| xwiki-platform-security | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-security-authentication-script | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-security-authentication-default | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-security-authentication-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-security-authorization-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-security-authorization-bridge | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-security-requiredrights-default | 2 | 2 | 0 | 0 | - | - | - | - |
| xwiki-platform-sharepage-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-skin-skinx | 4 | 4 | 0 | 0 | - | - | - | - |
| xwiki-platform-store-filesystem-oldcore | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-tag-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-tag-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-test-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-user-profile-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-vfs-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-web | 13 | 13 | 0 | 0 | - | - | - | - |
| xwiki-platform-webjars | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-webjars-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-web-templates | 15 | 15 | 0 | 0 | - | - | - | - |
| xwiki-platform-web-war | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-wiki-rest-default | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-wiki-ui-mainwiki | 3 | 3 | 0 | 0 | - | - | - | - |
| xwiki-platform-wysiwyg-api | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-xar-model | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-platform-xclass-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-plugin-scheduler | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-pro-macros | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-pro-macros-ui | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-rendering-syntax-xhtml | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-rendering-transformation-macro | 1 | 1 | 0 | 0 | - | - | - | - |
| xwiki-rendering-xml | 2 | 2 | 0 | 0 | - | - | - | - |
| xwork | 2 | 2 | 0 | 0 | - | - | - | - |
| xwork-core | 10 | 10 | 0 | 0 | - | - | - | - |
| xxl-conf-admin | 1 | 1 | 0 | 0 | - | - | - | - |
| xxl-job | 13 | 12 | 1 | 0 | - | - | - | - |
| xxl-job-admin | 7 | 7 | 0 | 0 | - | - | - | - |
| xxl-job-core | 6 | 6 | 0 | 0 | - | - | - | - |
| xxl-rpc-core | 2 | 2 | 0 | 0 | - | - | - | - |
| xxl-sso | 2 | 2 | 0 | 0 | - | - | - | - |
| XZ-utils | 1 | 1 | 0 | 0 | - | - | - | - |
| yamcs | 4 | 4 | 0 | 0 | - | - | - | - |
| yamcs-core | 6 | 6 | 0 | 0 | - | - | - | - |
| yaml-axis | 1 | 1 | 0 | 0 | - | - | - | - |
| yamlbeans | 2 | 2 | 0 | 0 | - | - | - | - |
| YApi | 1 | 0 | 1 | 0 | - | - | - | - |
| yauaa | 1 | 1 | 0 | 0 | - | - | - | - |
| yeswiki | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2025-31131/linux/vuls.py |
| yet-another-build-visualizer | 1 | 1 | 0 | 0 | - | - | - | - |
| youtrack-plugin | 1 | 1 | 0 | 0 | - | - | - | - |
| Zabbix | 7 | 6 | 1 | 0 | - | - | - | - |
| Zabbix SAML | 1 | 1 | 0 | 0 | - | - | - | - |
| Zammad | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2026-102489/linux/vuls.py |
| zanata | 1 | 1 | 0 | 0 | - | - | - | - |
| zap | 2 | 2 | 0 | 0 | - | - | - | - |
| zap-pipeline | 1 | 1 | 0 | 0 | - | - | - | - |
| ZenTao | 2 | 0 | 2 | 0 | - | - | - | - |
| ZenTaoPMS | 1 | 1 | 0 | 0 | - | - | - | - |
| zephyr-enterprise-test-management | 3 | 3 | 0 | 0 | - | - | - | - |
| zephyr-for-jira-test-management | 3 | 3 | 0 | 0 | - | - | - | - |
| zeppelin | 9 | 9 | 0 | 0 | - | - | - | - |
| zeppelin-interpreter | 3 | 3 | 0 | 0 | - | - | - | - |
| zeppelin-jdbc | 2 | 2 | 0 | 0 | - | - | - | - |
| zeppelin-server | 5 | 5 | 0 | 0 | - | - | - | - |
| zeppelin-shell | 1 | 1 | 0 | 0 | - | - | - | - |
| zeppelin-web | 2 | 2 | 0 | 0 | - | - | - | - |
| Zimbra | 17 | 17 | 0 | 17 | linux |  |  | python/CVE-2018-6882/linux/vuls.py |
| zip4j | 3 | 3 | 0 | 0 | - | - | - | - |
| zipkin-server | 1 | 1 | 0 | 0 | - | - | - | - |
| ZK Framework | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2022-36537/linux/vuls.py |
| zohoqengine | 1 | 1 | 0 | 0 | - | - | - | - |
| zoneminder | 1 | 1 | 0 | 1 | linux |  |  | python/CVE-2024-43360/linux/vuls.py |
| zookeeper | 9 | 9 | 0 | 0 | - | - | - | - |
| zoom | 2 | 2 | 0 | 0 | - | - | - | - |
| zos-connector | 1 | 1 | 0 | 0 | - | - | - | - |
| zserio-runtime | 1 | 1 | 0 | 0 | - | - | - | - |
| zt-zip | 1 | 1 | 0 | 0 | - | - | - | - |
| zulip | 1 | 1 | 0 | 0 | - | - | - | - |
| 向日葵 | 1 | 1 | 0 | 0 | - | - | - | - |
| 帆软 FineReport | 0 | 0 | 0 | 1 | linux | jar_maps_fd | -RELEASE | python/CNVD-2025-30834/linux/vuls.py |
| 帆软 FineReport/FineBI/FineDatalink | 0 | 0 | 0 | 1 | windows |  | -RELEASE | python/CNVD-2025-30834/windows/vuls.py |
| 帆软软件有限公司 FineReport
帆软软件有限公司 FineBI
帆软软件有限公司 FineDataLink | 1 | 1 | 0 | 0 | - | - | - | - |
| 未知 | 2 | 2 | 0 | 0 | - | - | - | - |
| 泛微e-cology OA系统 | 2 | 0 | 2 | 0 | - | - | - | - |
| 深信服SSL VPN | 1 | 1 | 0 | 0 | - | - | - | - |
| 瑞友天翼应用虚拟化系统 | 2 | 0 | 2 | 0 | - | - | - | - |
| 用友NC | 1 | 0 | 1 | 0 | - | - | - | - |
| 用友NC BeanShell | 1 | 1 | 0 | 0 | - | - | - | - |
| 用友畅捷通T+ | 1 | 1 | 0 | 0 | - | - | - | - |
| 致远OA | 1 | 0 | 1 | 0 | - | - | - | - |
| 通达OA | 2 | 0 | 2 | 0 | - | - | - | - |
| 金山软件 WPS | 1 | 1 | 0 | 0 | - | - | - | - |
| 骑士CMS | 1 | 0 | 1 | 0 | - | - | - | - |

统计：软件条目 3248（知识库 2974 / 脚本库 444），两库均有 170；vuls.py 2930 个；知识库行数 7816。