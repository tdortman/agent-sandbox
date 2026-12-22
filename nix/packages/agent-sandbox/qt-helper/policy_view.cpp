#include "policy_view.h"

#include <algorithm>
#include <QApplication>
#include <QFontDatabase>
#include <QHeaderView>
#include <QIcon>
#include <QJsonArray>
#include <QKeyEvent>
#include <QPainter>
#include <QPainterPath>
#include <QResizeEvent>
#include <QScrollBar>
#include <QStyledItemDelegate>

namespace {

enum Role {
    IsGroup = Qt::UserRole + 1,
    Access,
    Target,
    Host,
    Reach,
    Note,
    Count,
    BroadCount,
};

constexpr int PADDING = 8;
constexpr int GAP = 10;
constexpr int CHIP_PADDING = 7;
constexpr int RADIUS = 5;
// Groups open on their own while the whole list stays this short.
constexpr int EXPAND_ALL_RULES = 14;

struct GroupStyle {
    const char* kind;
    const char* icon;
};

constexpr GroupStyle GROUP_STYLES[] = {
    {"sudo", "dialog-password"},
    {"files", "folder"},
    {"resources", "drive-harddisk"},
    {"network", "globe"},
    {"services", "preferences-system"},
    {"remote", "network-server"},
};

QColor mix(const QColor& over, const QColor& under, qreal amount) {
    return QColor::fromRgbF(
        float(over.redF() * amount + under.redF() * (1 - amount)),
        float(over.greenF() * amount + under.greenF() * (1 - amount)),
        float(over.blueF() * amount + under.blueF() * (1 - amount))
    );
}

QFont monospace() {
    QFont font = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    font.setPointSizeF(QApplication::font().pointSizeF());
    return font;
}

QFont smaller(QFont font) {
    font.setPointSizeF(font.pointSizeF() * 0.9);
    return font;
}

// Where the parts of one rule go inside a row of some width.
struct RuleLayout {
    QRect chip;
    QRect host;
    QRect target;
    QRect reach;
    int height = 0;
};

class RuleDelegate : public QStyledItemDelegate {
public:
    explicit RuleDelegate(PolicyView* view) : QStyledItemDelegate(view), view_(view) {}

    void setChipWidth(int width) { chipWidth_ = width; }

    static int chipWidthFor(const QString& access) {
        return QFontMetrics(smaller(QApplication::font())).horizontalAdvance(access) + 2 * CHIP_PADDING;
    }

    QSize sizeHint(const QStyleOptionViewItem&, const QModelIndex& index) const override {
        const int width = view_->viewport()->width();
        if (index.data(IsGroup).toBool()) {
            return {width, QFontMetrics(QApplication::font()).height() + 2 * PADDING};
        }
        return {width, layoutRule(index, QRect(0, 0, width, 0)).height};
    }

    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        // Rows span the view whatever the item's depth.
        const QRect row(0, option.rect.top(), view_->viewport()->width(), option.rect.height());
        if (index.data(IsGroup).toBool()) {
            paintGroup(painter, option, index, row);
        } else {
            paintRule(painter, option, index, row);
        }
        painter->restore();
    }

private:
    RuleLayout layoutRule(const QModelIndex& index, const QRect& row) const {
        const QFont small = smaller(QApplication::font());
        const QFontMetrics smallMetrics(small);
        const QFontMetrics mono(monospace());
        RuleLayout out;
        const int left = row.left() + 2 * PADDING + 16;
        const int chipHeight = smallMetrics.height() + 4;
        out.chip = QRect(left, row.top() + PADDING, chipWidth_, chipHeight);
        const int x = left + chipWidth_ + GAP;
        const int width = std::max(80, row.right() - 2 * PADDING - x);
        int y = row.top() + PADDING + (chipHeight - mono.height()) / 2;
        const QString host = index.data(Host).toString();
        if (!host.isEmpty()) {
            const QRect bounds = smallMetrics.boundingRect(
                QRect(0, 0, width, 100000), Qt::TextWrapAnywhere, host
            );
            out.host = QRect(x, y, width, bounds.height());
            y += bounds.height() + 1;
        }
        const QRect bounds = mono.boundingRect(
            QRect(0, 0, width, 100000), Qt::TextWrapAnywhere, index.data(Target).toString()
        );
        out.target = QRect(x, y, width, bounds.height());
        y += bounds.height();
        const QString reach = index.data(Reach).toString();
        if (!reach.isEmpty()) {
            const QRect reachBounds = smallMetrics.boundingRect(
                QRect(0, 0, width, 100000), Qt::TextWordWrap, reach
            );
            out.reach = QRect(x, y + 2, width, reachBounds.height());
            y += 2 + reachBounds.height();
        }
        out.height = std::max(y, out.chip.bottom()) - row.top() + PADDING;
        return out;
    }

    static void fill(QPainter* painter, const QRectF& rect, qreal radius, const QColor& color) {
        QPainterPath path;
        path.addRoundedRect(rect, radius, radius);
        painter->fillPath(path, color);
    }

    static void focusRing(QPainter* painter, const QStyleOptionViewItem& option, const QRectF& rect) {
        if (!(option.state & QStyle::State_HasFocus)) return;
        painter->setPen(QPen(option.palette.color(QPalette::Highlight), 1));
        painter->setBrush(Qt::NoBrush);
        painter->drawRoundedRect(rect.adjusted(0.5, 0.5, -0.5, -0.5), RADIUS, RADIUS);
    }

    void paintGroup(
        QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index, const QRect& row
    ) const {
        const QPalette& palette = option.palette;
        const QColor base = palette.color(QPalette::Base);
        const bool hovered = option.state & QStyle::State_MouseOver;
        const QRectF header = QRectF(row).adjusted(4, 3, -4, -1);
        fill(painter, header, RADIUS, mix(palette.color(QPalette::Text), base, hovered ? 0.12 : 0.07));
        focusRing(painter, option, header);

        QStyleOption arrow;
        arrow.palette = palette;
        arrow.state = QStyle::State_Enabled;
        const int middle = row.center().y() + 1;
        arrow.rect = QRect(row.left() + PADDING + 2, middle - 5, 10, 10);
        view_->style()->drawPrimitive(
            view_->isExpanded(index) ? QStyle::PE_IndicatorArrowDown : QStyle::PE_IndicatorArrowRight,
            &arrow, painter, view_
        );
        int x = arrow.rect.right() + GAP;
        const QIcon icon = index.data(Qt::DecorationRole).value<QIcon>();
        if (!icon.isNull()) {
            icon.paint(painter, QRect(x, middle - 8, 16, 16));
            x += 16 + GAP - 2;
        }

        // Counts sit at the right edge.
        int right = row.right() - 2 * PADDING;
        const QFont small = smaller(QApplication::font());
        const QFontMetrics smallMetrics(small);
        painter->setFont(small);
        const QString count = index.data(Count).toString();
        const int countWidth = smallMetrics.horizontalAdvance(count);
        painter->setPen(mutedColor(palette));
        painter->drawText(QRect(right - countWidth, row.top() + 2, countWidth, row.height()), Qt::AlignVCenter, count);
        right -= countWidth + GAP;
        if (const int broad = index.data(BroadCount).toInt(); broad > 0) {
            const QString text = QStringLiteral("%1 very broad").arg(broad);
            const int width = smallMetrics.horizontalAdvance(text) + 2 * CHIP_PADDING;
            const QRect badge(right - width, middle - smallMetrics.height() / 2 - 1, width, smallMetrics.height() + 2);
            const QColor caution = cautionColor(palette);
            fill(painter, badge, badge.height() / 2.0, mix(caution, base, 0.2));
            painter->setPen(caution);
            painter->drawText(badge, Qt::AlignCenter, text);
            right -= width + GAP;
        }

        QFont bold = QApplication::font();
        bold.setBold(true);
        painter->setFont(bold);
        painter->setPen(palette.color(QPalette::Text));
        const QString title = index.data(Qt::DisplayRole).toString();
        const int titleWidth = QFontMetrics(bold).horizontalAdvance(title);
        painter->drawText(QRect(x, row.top() + 2, right - x, row.height()), Qt::AlignVCenter, title);
        x += titleWidth + GAP;
        const QString note = index.data(Note).toString();
        if (!note.isEmpty() && x < right) {
            painter->setFont(small);
            painter->setPen(mutedColor(palette));
            painter->drawText(
                QRect(x, row.top() + 2, right - x, row.height()), Qt::AlignVCenter,
                smallMetrics.elidedText(note, Qt::ElideRight, right - x)
            );
        }
    }

    void paintRule(
        QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index, const QRect& row
    ) const {
        const QPalette& palette = option.palette;
        const QColor base = palette.color(QPalette::Base);
        const QColor caution = cautionColor(palette);
        const bool broad = !index.data(Reach).toString().isEmpty();
        const QRectF body = QRectF(row).adjusted(4, 1, -4, -1);
        if (broad) {
            fill(painter, body, RADIUS, mix(caution, base, 0.1));
            fill(painter, QRectF(body.left(), body.top(), 3, body.height()), 1.5, caution);
        } else if (option.state & QStyle::State_MouseOver) {
            fill(painter, body, RADIUS, mix(palette.color(QPalette::Text), base, 0.04));
        }
        focusRing(painter, option, body);

        const RuleLayout parts = layoutRule(index, row);
        const QFont small = smaller(QApplication::font());
        const QString access = index.data(Access).toString();
        painter->setFont(small);
        if (!access.isEmpty()) {
            const QRect chip(parts.chip.topLeft(), QSize(chipWidthFor(access), parts.chip.height()));
            const QColor tone = broad ? caution : palette.color(QPalette::Text);
            fill(painter, chip, RADIUS - 1, mix(tone, base, broad ? 0.22 : 0.1));
            painter->setPen(broad ? caution : palette.color(QPalette::Text));
            painter->drawText(chip, Qt::AlignCenter, access);
        }
        if (!parts.host.isNull()) {
            painter->setPen(mutedColor(palette));
            painter->drawText(parts.host, Qt::TextWrapAnywhere, index.data(Host).toString());
        }
        if (!parts.reach.isNull()) {
            painter->setPen(caution);
            painter->drawText(parts.reach, Qt::TextWordWrap, index.data(Reach).toString());
        }
        painter->setFont(access.isEmpty() ? small : monospace());
        painter->setPen(access.isEmpty() ? mutedColor(palette) : palette.color(QPalette::Text));
        painter->drawText(parts.target, Qt::TextWrapAnywhere, index.data(Target).toString());
    }

    PolicyView* view_;
    int chipWidth_ = 0;
};

QIcon groupIcon(const QString& kind) {
    for (const GroupStyle& style : GROUP_STYLES) {
        if (kind == QLatin1String(style.kind)) return QIcon::fromTheme(QLatin1String(style.icon));
    }
    return {};
}

}  // namespace

QColor cautionColor(const QPalette& palette) {
    return palette.color(QPalette::Base).lightnessF() < 0.5f ? QColor(0xf2, 0xa9, 0x3b) : QColor(0x96, 0x4b, 0x00);
}

QColor mutedColor(const QPalette& palette) {
    return mix(palette.color(QPalette::WindowText), palette.color(QPalette::Window), 0.68);
}

PolicyView::PolicyView(QWidget* parent) : QTreeWidget(parent) {
    setItemDelegate(new RuleDelegate(this));
    setHeaderHidden(true);
    setColumnCount(1);
    // The delegate draws the arrows and indents the rules.
    setRootIsDecorated(false);
    setIndentation(0);
    setExpandsOnDoubleClick(false);
    setSelectionMode(QAbstractItemView::NoSelection);
    setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setMouseTracking(true);
    setAccessibleName("Rules this file allows");
    connect(this, &QTreeWidget::itemClicked, this, [](QTreeWidgetItem* item) {
        if (item->childCount() > 0) item->setExpanded(!item->isExpanded());
    });
}

bool PolicyView::setListing(const QJsonObject& listing) {
    if (!listing.value("groups").isArray()) return false;
    int chipWidth = 0;
    for (const QJsonValue& rawGroup : listing.value("groups").toArray()) {
        const QJsonObject group = rawGroup.toObject();
        if (!group.value("title").isString() || !group.value("rules").isArray()) return false;
        const QString title = group.value("title").toString();
        const int omitted = group.value("omitted").toInt();
        const int omittedBroad = group.value("omitted_broad").toInt();
        int broad = omittedBroad;
        auto* header = new QTreeWidgetItem(this, {title});
        header->setData(0, IsGroup, true);
        header->setData(0, Note, group.value("note").toString());
        header->setIcon(0, groupIcon(group.value("kind").toString()));

        const QJsonArray rules = group.value("rules").toArray();
        for (const QJsonValue& rawRule : rules) {
            const QJsonObject rule = rawRule.toObject();
            if (!rule.value("access").isString() || !rule.value("target").isString()) return false;
            const QString access = rule.value("access").toString();
            const QString target = rule.value("target").toString();
            const QString host = rule.value("host").toString();
            const QString reach = rule.value("reach").toString();
            auto* item = new QTreeWidgetItem(header);
            item->setData(0, Access, access);
            item->setData(0, Target, target);
            item->setData(0, Host, host);
            item->setData(0, Reach, reach.isEmpty() ? reach : "Very broad: covers " + reach);
            QString spoken = host.isEmpty() ? access + " " + target : host + ": " + access + " " + target;
            if (!reach.isEmpty()) {
                ++broad;
                spoken += ". Very broad: covers " + reach;
                if (!reaches_.contains(reach)) reaches_.append(reach);
            }
            item->setData(0, Qt::AccessibleTextRole, spoken);
            chipWidth = std::max(chipWidth, RuleDelegate::chipWidthFor(access));
        }
        if (omitted > 0) {
            auto* item = new QTreeWidgetItem(header);
            QString text = QStringLiteral("%1 more not shown here. Read the file to see them.").arg(omitted);
            item->setData(0, Target, text);
            if (omittedBroad > 0) {
                item->setData(0, Reach, QStringLiteral("%1 of them very broad").arg(omittedBroad));
            }
            item->setData(0, Qt::AccessibleTextRole, text);
        }
        const int count = int(rules.size()) + omitted;
        ruleCount_ += count;
        broadCount_ += broad;
        header->setData(0, Count, count == 1 ? QStringLiteral("1 rule") : QStringLiteral("%1 rules").arg(count));
        header->setData(0, BroadCount, broad);
        header->setData(0, Qt::AccessibleTextRole, QStringLiteral("%1, %2 rules, %3 very broad").arg(title).arg(count).arg(broad));
    }
    static_cast<RuleDelegate*>(itemDelegate())->setChipWidth(std::min(chipWidth, 150));
    for (int row = 0; row < topLevelItemCount(); ++row) {
        QTreeWidgetItem* group = topLevelItem(row);
        // What deserves a look is never behind a closed group.
        group->setExpanded(
            ruleCount_ <= EXPAND_ALL_RULES || group->data(0, BroadCount).toInt() > 0 ||
            group->data(0, Note).toString().size() > 0
        );
    }
    if (topLevelItemCount() > 0) setCurrentItem(topLevelItem(0));
    return true;
}

void PolicyView::setFilter(const QString& text) {
    for (int row = 0; row < topLevelItemCount(); ++row) {
        QTreeWidgetItem* group = topLevelItem(row);
        bool any = false;
        for (int child = 0; child < group->childCount(); ++child) {
            QTreeWidgetItem* rule = group->child(child);
            const bool match = text.isEmpty() ||
                rule->data(0, Qt::AccessibleTextRole).toString().contains(text, Qt::CaseInsensitive);
            rule->setHidden(!match);
            any |= match;
        }
        group->setHidden(!any);
        if (!text.isEmpty() && any) group->setExpanded(true);
    }
}

int PolicyView::contentHeight() const {
    int height = 2 * frameWidth() + 4;
    const QStyleOptionViewItem option;
    const auto rowHeight = [&](const QModelIndex& index) { return itemDelegate()->sizeHint(option, index).height(); };
    for (int row = 0; row < topLevelItemCount(); ++row) {
        const QModelIndex group = model()->index(row, 0);
        height += rowHeight(group);
        if (!isExpanded(group)) continue;
        for (int child = 0; child < model()->rowCount(group); ++child) {
            height += rowHeight(model()->index(child, 0, group));
        }
    }
    return height;
}

void PolicyView::keyPressEvent(QKeyEvent* event) {
    switch (event->key()) {
        case Qt::Key_Return:
        case Qt::Key_Enter:
        case Qt::Key_Space:
            // Left to the dialog, these would press its default button.
            if (QTreeWidgetItem* item = currentItem(); item != nullptr && item->childCount() > 0) {
                item->setExpanded(!item->isExpanded());
            }
            break;
        default:
            QTreeWidget::keyPressEvent(event);
    }
}

void PolicyView::resizeEvent(QResizeEvent* event) {
    QTreeWidget::resizeEvent(event);
    // Row heights follow the width, as rules wrap.
    if (event->size().width() != event->oldSize().width()) scheduleDelayedItemsLayout();
}

void PolicyView::changeEvent(QEvent* event) {
    QTreeWidget::changeEvent(event);
    if (event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange) scheduleDelayedItemsLayout();
}
