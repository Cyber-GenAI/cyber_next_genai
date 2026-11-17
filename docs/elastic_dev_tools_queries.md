# کوئری‌های Kibana Dev Tools برای بازسازی زنجیرهٔ حمله

این کوئری‌ها مرحلهٔ **بازیابی** کلاس `ElasticSearchClient` را بدون پایتون تکرار می‌کنند و از همان `build_alert_query` ساخته شده‌اند. گروه‌بندی هشدارها به زنجیره در پایتون انجام می‌شود (`correlation/chain_correlator.py`)، چون یافتن اجزای هم‌بند را نمی‌شود با یک aggregation نوشت.

## چرا کوئری قبلی کافی نبود

- `terms` روی `kibana.alert.ancestors.id` هشدارهایی را کنار هم می‌گذارد که از **یک رویداد مبدأ** آمده‌اند؛ این منشأ است، نه پیشرفت حمله.
- فیلتر `exists` روی همان فیلد بی‌اثر است، چون هر هشداری آن را دارد.
- `top_hits` بیش از ۱۰۰ نتیجه نمی‌دهد و صفحه‌بندی ندارد.
- `@timestamp` زمان **ساخت هشدار** است، نه زمان رویداد. زمان رویداد در `kibana.alert.original_time` است.

## ترتیب اجرا

نام index را با محیط خودتان تطبیق دهید. اگر نقش شما اجازه می‌دهد، alias رسمی هشدارها (`.alerts-security.alerts-default`) بهتر از index پشتیبان `.internal.*` است؛ نامش را با `GET _alias/.alerts-security*` بررسی کنید.

### ۰. بررسی mapping فیلدهای کلیدی

اگر فیلدی در خروجی نبود، این اثر را دارد:

- `kibana.alert.original_time`: همبسته‌ساز به `@timestamp` (زمان ساخت هشدار) برمی‌گردد و ترتیب زمانی کم‌دقت‌تر می‌شود.
- `kibana.alert.rule.threat.tactic.id`: پیش‌نمایش مرحلهٔ ۵ نتیجه‌ای نمی‌دهد و رتبه‌بندی بر پایهٔ تعداد تاکتیک‌ها ضعیف می‌شود.
- `process.entity_id`: پیوند «شجرهٔ فرایند» برای آن هشدارها ساخته نمی‌شود و فقط شواهد ضعیف‌تر (نشست میزبان) می‌ماند.

```
GET /.internal.alerts-security.alerts-default-*/_mapping/field/kibana.alert.rule.threat.tactic.id,kibana.alert.original_time,kibana.alert.building_block_type,host.id,process.entity_id
```

### ۱. باز کردن point-in-time

مقدار `id` برگشتی را در مرحلهٔ ۲ بگذارید.

```
POST /.internal.alerts-security.alerts-default-*/_pit?keep_alive=2m
```

### ۲. صفحهٔ اول

```
GET /_search
{
  "size": 100,
  "track_total_hits": false,
  "query": {
    "bool": {
      "filter": [
        {
          "range": {
            "@timestamp": {
              "gte": "now/y",
              "lte": "now"
            }
          }
        },
        {
          "terms": {
            "kibana.alert.workflow_status": [
              "open",
              "acknowledged"
            ]
          }
        },
        {
          "range": {
            "kibana.alert.risk_score": {
              "gte": 0
            }
          }
        },
        {
          "bool": {
            "should": [
              {
                "exists": {
                  "field": "host.id"
                }
              },
              {
                "exists": {
                  "field": "host.name"
                }
              }
            ],
            "minimum_should_match": 1
          }
        }
      ],
      "must_not": [
        {
          "exists": {
            "field": "kibana.alert.building_block_type"
          }
        }
      ]
    }
  },
  "_source": {
    "includes": [
      "@timestamp",
      "kibana.alert.original_time",
      "source.ip",
      "source.port",
      "destination.ip",
      "destination.port",
      "host.id",
      "host.name",
      "host.ip",
      "user.id",
      "user.name",
      "user.domain",
      "process.entity_id",
      "process.parent.entity_id",
      "process.Ext.ancestry",
      "process.parent.pid",
      "process.parent.name",
      "process.pid",
      "process.name",
      "process.executable",
      "process.command_line",
      "file.path",
      "file.name",
      "file.hash.md5",
      "file.hash.sha1",
      "file.hash.sha256",
      "network.transport",
      "network.protocol",
      "kibana.alert.severity",
      "kibana.alert.risk_score",
      "kibana.alert.rule.rule_id",
      "kibana.alert.rule.name",
      "kibana.alert.rule.threat",
      "kibana.alert.rule.threat.*",
      "kibana.alert.ancestors",
      "kibana.alert.workflow_status",
      "kibana.alert.uuid"
    ]
  },
  "sort": [
    {
      "@timestamp": "asc"
    },
    {
      "_shard_doc": "asc"
    }
  ],
  "pit": {
    "id": "<PIT_ID از مرحلهٔ ۱>",
    "keep_alive": "2m"
  }
}
```

### ۳. صفحهٔ بعد

مقدار `search_after` را از فیلد `sort` آخرین hit صفحهٔ قبل بردارید و `pit.id` را با `pit_id` جدیدِ پاسخ جایگزین کنید (ممکن است بین صفحه‌ها عوض شود). تا وقتی `hits` خالی برنگشته ادامه دهید.

```
GET /_search
{
  "size": 100,
  "track_total_hits": false,
  "query": {
    "bool": {
      "filter": [
        {
          "range": {
            "@timestamp": {
              "gte": "now/y",
              "lte": "now"
            }
          }
        },
        {
          "terms": {
            "kibana.alert.workflow_status": [
              "open",
              "acknowledged"
            ]
          }
        },
        {
          "range": {
            "kibana.alert.risk_score": {
              "gte": 0
            }
          }
        },
        {
          "bool": {
            "should": [
              {
                "exists": {
                  "field": "host.id"
                }
              },
              {
                "exists": {
                  "field": "host.name"
                }
              }
            ],
            "minimum_should_match": 1
          }
        }
      ],
      "must_not": [
        {
          "exists": {
            "field": "kibana.alert.building_block_type"
          }
        }
      ]
    }
  },
  "_source": {
    "includes": [
      "@timestamp",
      "kibana.alert.original_time",
      "source.ip",
      "source.port",
      "destination.ip",
      "destination.port",
      "host.id",
      "host.name",
      "host.ip",
      "user.id",
      "user.name",
      "user.domain",
      "process.entity_id",
      "process.parent.entity_id",
      "process.Ext.ancestry",
      "process.parent.pid",
      "process.parent.name",
      "process.pid",
      "process.name",
      "process.executable",
      "process.command_line",
      "file.path",
      "file.name",
      "file.hash.md5",
      "file.hash.sha1",
      "file.hash.sha256",
      "network.transport",
      "network.protocol",
      "kibana.alert.severity",
      "kibana.alert.risk_score",
      "kibana.alert.rule.rule_id",
      "kibana.alert.rule.name",
      "kibana.alert.rule.threat",
      "kibana.alert.rule.threat.*",
      "kibana.alert.ancestors",
      "kibana.alert.workflow_status",
      "kibana.alert.uuid"
    ]
  },
  "sort": [
    {
      "@timestamp": "asc"
    },
    {
      "_shard_doc": "asc"
    }
  ],
  "pit": {
    "id": "<PIT_ID از مرحلهٔ ۱>",
    "keep_alive": "2m"
  },
  "search_after": [
    1759999999999,
    4194305
  ]
}
```

### ۴. بستن point-in-time

```
DELETE /_pit
{
  "id": "<PIT_ID>"
}
```

### ۵. پیش‌نمایش: میزبان‌هایی با دست‌کم دو تاکتیک

فقط برای شناخت داده است و در خط لولهٔ پایتون استفاده نمی‌شود. `bucket_selector` پس از صفحه‌بندی composite اجرا می‌شود، پس ممکن است صفحه‌ها خالی‌تر از انتظار باشند. حرکت جانبی بین میزبان‌ها در این پیش‌نمایش دیده نمی‌شود.

```
GET /.internal.alerts-security.alerts-default-*/_search
{
  "size": 0,
  "track_total_hits": false,
  "query": {
    "bool": {
      "filter": [
        {
          "range": {
            "@timestamp": {
              "gte": "now/y",
              "lte": "now"
            }
          }
        },
        {
          "terms": {
            "kibana.alert.workflow_status": [
              "open",
              "acknowledged"
            ]
          }
        },
        {
          "range": {
            "kibana.alert.risk_score": {
              "gte": 0
            }
          }
        },
        {
          "bool": {
            "should": [
              {
                "exists": {
                  "field": "host.id"
                }
              },
              {
                "exists": {
                  "field": "host.name"
                }
              }
            ],
            "minimum_should_match": 1
          }
        }
      ],
      "must_not": [
        {
          "exists": {
            "field": "kibana.alert.building_block_type"
          }
        }
      ]
    }
  },
  "aggs": {
    "by_host": {
      "composite": {
        "size": 500,
        "sources": [
          {
            "host": {
              "terms": {
                "field": "host.id"
              }
            }
          }
        ]
      },
      "aggs": {
        "first_alert": {
          "min": {
            "field": "@timestamp"
          }
        },
        "last_alert": {
          "max": {
            "field": "@timestamp"
          }
        },
        "max_risk": {
          "max": {
            "field": "kibana.alert.risk_score"
          }
        },
        "tactics": {
          "cardinality": {
            "field": "kibana.alert.rule.threat.tactic.id"
          }
        },
        "multi_tactic_only": {
          "bucket_selector": {
            "buckets_path": {
              "t": "tactics"
            },
            "script": "params.t >= 2"
          }
        }
      }
    }
  }
}
```

### ۶. شمارش هشدارهای بازهٔ زمانی

همان فیلتر مرحلهٔ ۲ را می‌شمارد (`attack-chain check` همین را اجرا می‌کند). اگر عدد خیلی بزرگ است، پیش از اجرا بازه را کوچک کنید؛ سقف دانلود `CHAIN_MAX_ALERTS_SCANNED` است.

```
GET /.internal.alerts-security.alerts-default-*/_count
{
  "query": {
    "bool": {
      "filter": [
        {
          "range": {
            "@timestamp": {
              "gte": "now/y",
              "lte": "now"
            }
          }
        },
        {
          "terms": {
            "kibana.alert.workflow_status": [
              "open",
              "acknowledged"
            ]
          }
        },
        {
          "range": {
            "kibana.alert.risk_score": {
              "gte": 0
            }
          }
        },
        {
          "bool": {
            "should": [
              {
                "exists": {
                  "field": "host.id"
                }
              },
              {
                "exists": {
                  "field": "host.name"
                }
              }
            ],
            "minimum_should_match": 1
          }
        }
      ],
      "must_not": [
        {
          "exists": {
            "field": "kibana.alert.building_block_type"
          }
        }
      ]
    }
  }
}
```

### ۷. قالب index برای زنجیره‌های ذخیره‌شده

پایتون این قالب را خودش نصب می‌کند (`attack-chain schema init --target elastic` یا آغاز `attack-chain process`)؛ اینجا برای اجرای دستی است و به دسترسی `manage_index_templates` نیاز دارد. بدنه از `ElasticSearchClient.build_target_template()` ساخته شده است. اجرای دوباره بی‌خطر است.

```
PUT _index_template/attack-chains-template
{
  "index_patterns": [
    "attack-chains",
    "attack-chains-*"
  ],
  "priority": 250,
  "version": 1,
  "template": {
    "settings": {
      "number_of_shards": 1,
      "index.mapping.ignore_malformed": true
    },
    "mappings": {
      "dynamic_templates": [
        {
          "strings_are_keywords": {
            "match_mapping_type": "string",
            "mapping": {
              "type": "keyword",
              "ignore_above": 1024
            }
          }
        }
      ],
      "properties": {
        "chainId": {
          "type": "keyword"
        },
        "size": {
          "type": "integer"
        },
        "totalSize": {
          "type": "integer"
        },
        "truncated": {
          "type": "boolean"
        },
        "firstTimestamp": {
          "type": "date"
        },
        "lastTimestamp": {
          "type": "date"
        },
        "storedAt": {
          "type": "date"
        },
        "logEvents": {
          "properties": {
            "timestamp": {
              "type": "date"
            },
            "alertTimestamp": {
              "type": "date"
            },
            "riskScore": {
              "type": "float"
            }
          }
        },
        "correlation": {
          "properties": {
            "first_event_time": {
              "type": "date"
            },
            "last_event_time": {
              "type": "date"
            },
            "max_risk_score": {
              "type": "float"
            }
          }
        }
      }
    }
  }
}
```

نام index روزانه از **روز شروع زنجیره** (`firstTimestamp`، به وقت UTC) می‌آید، نه روز پردازش: پردازش دوبارهٔ همان زنجیره در همان index و با همان `_id` می‌نشیند و سند را جایگزین می‌کند. با `TARGET_INDEX_ROLLOVER=none` یک index واحد خواهید داشت. اگر بازهٔ پردازش چند ماه باشد، به همان تعداد روز index کوچک ساخته می‌شود.

### ۸. مرور زنجیره‌های ذخیره‌شده

```
GET /attack-chains*/_search
{
  "size": 20,
  "_source": [
    "chainId",
    "size",
    "totalSize",
    "truncated",
    "firstTimestamp",
    "lastTimestamp",
    "correlation.max_risk_score",
    "correlation.strong_links",
    "correlation.weak_only",
    "correlation.tactics",
    "correlation.hosts"
  ],
  "query": {
    "match_all": {}
  },
  "sort": [
    {
      "lastTimestamp": "desc"
    }
  ]
}
```
