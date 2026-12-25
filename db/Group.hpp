#pragma once

#include "main/NekoRay.hpp"
#include "ProxyEntity.hpp"

namespace NekoRay {
    class Group : public JsonStore {
    public:
        int id = -1;
        bool archive = false;
        QString name = "";
        QString url = "";
        QString info = "";
        qint64 last_update = 0;

        // list ui
        // mod11: default ON for newly created groups (user request).
        // Saved groups keep their stored value; a group JSON saved
        // before this field existed has no key, so it loads as ON.
        bool manually_column_width = true;
        QList<int> column_width;
        QList<int> order;

        Group();

        // 按 id 顺序
        [[nodiscard]] QList<QSharedPointer<ProxyEntity>> Profiles() const;

        // 按 显示 顺序
        [[nodiscard]] QList<QSharedPointer<ProxyEntity>> ProfilesWithOrder() const;
    };
} // namespace NekoRay
