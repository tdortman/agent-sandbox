// Standalone Qt dialog helper for agent-sandbox policy prompts.
// The binary links only Qt Widgets; Nix supplies matching KDE theme plugins.
#include <getopt.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <QApplication>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QFontDatabase>
#include <QFormLayout>
#include <QFrame>
#include <QHash>
#include <QHBoxLayout>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QPalette>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QStyle>
#include <QVBoxLayout>

#include "policy_view.h"

static constexpr qint64 MAX_REVIEW_REQUEST_BYTES = 64 * 1024;
// A policy list with more rules than this can be filtered.
static constexpr int FILTER_FROM_RULES = 12;
// A rule with more rows than this scrolls instead of growing the dialog.
static constexpr int MAX_VISIBLE_RULE_ROWS = 12;

static void usage(FILE* fp, const char* argv0) {
    fprintf(fp, "Usage: %s --review\n", argv0);
    std::exit(fp == stderr ? EXIT_FAILURE : EXIT_SUCCESS);
}

static QByteArray readBoundedLine() {
    QByteArray input;
    char buffer[4096];
    while (std::fgets(buffer, int(sizeof(buffer)), stdin) != nullptr) {
        input.append(buffer);
        if (input.size() > MAX_REVIEW_REQUEST_BYTES) return {};
        if (input.endsWith('\n')) return input;
    }
    return {};
}

static bool readJsonObject(const QByteArray& raw, QJsonObject* out) {
    if (raw.isEmpty()) return false;
    QJsonParseError error;
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject()) return false;
    *out = doc.object();
    return true;
}

static bool populateCombo(QComboBox* combo, const QJsonArray& items) {
    for (const QJsonValue& raw : items) {
        const QJsonObject item = raw.toObject();
        if (!item.value("value").isString() || !item.value("label").isString()) return false;
        combo->addItem(item.value("label").toString(), item.value("value").toString());
    }
    return true;
}

static QLabel* makeLabel(const QString& text, QWidget* parent, const QString& accessibleName, bool selectable = true) {
    auto* label = new QLabel(text, parent);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    if (selectable) label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    label->setAccessibleName(accessibleName);
    label->setFocusPolicy(Qt::NoFocus);
    return label;
}

static void setBold(QWidget* widget, int sizeDelta = 0) {
    auto font = widget->font();
    font.setBold(true);
    if (sizeDelta != 0) font.setPointSize(font.pointSize() + sizeDelta);
    widget->setFont(font);
}

static QFormLayout* makeForm(int topMargin = 0) {
    auto* form = new QFormLayout();
    form->setContentsMargins(0, topMargin, 0, 0);
    form->setHorizontalSpacing(12);
    form->setVerticalSpacing(4);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    return form;
}

static QString scopeSuffix(const QString& scopeValue) {
    if (scopeValue == "once") return "once";
    if (scopeValue == "global") return "everywhere";
    if (scopeValue == "session") return "for this session";
    if (scopeValue == "project_package") return "for this package";
    if (scopeValue == "project") return "for this project";
    return "for this package everywhere";
}

// Sends the answer and closes the dialog, or shows why it was not accepted.
static void submitAnswer(
    QDialog& dialog, QLabel* errorLabel, const QString& action, const QString& scope, const QJsonObject& values
) {
    const QByteArray output = QJsonDocument(QJsonObject{
        {"action", action}, {"scope", scope}, {"values", values}
    }).toJson(QJsonDocument::Compact);
    if (std::fwrite(output.constData(), 1, size_t(output.size()), stdout) != size_t(output.size()) ||
        std::fputc('\n', stdout) == EOF) {
        dialog.done(QDialog::Rejected);
        return;
    }
    std::fflush(stdout);
    char line[4096];
    QJsonObject object;
    if (std::fgets(line, int(sizeof(line)), stdin) == nullptr ||
        !readJsonObject(QByteArray(line).trimmed(), &object)) {
        dialog.done(QDialog::Rejected);
    } else if (object.value("valid").toBool()) {
        dialog.done(QDialog::Accepted);
    } else {
        errorLabel->setText(object.value("error").toString("Invalid input."));
        errorLabel->show();
    }
}

static QLabel* makeErrorLabel(QWidget* parent) {
    auto* label = new QLabel(parent);
    label->setWordWrap(true);
    label->setStyleSheet("QLabel { color: red; }");
    label->hide();
    return label;
}

static void setMuted(QWidget* widget) {
    QPalette palette = widget->palette();
    palette.setColor(QPalette::WindowText, mutedColor(palette));
    widget->setPalette(palette);
}

static QString contextValue(const QJsonArray& context, const QString& label) {
    for (const QJsonValue& row : context) {
        if (row.toObject().value("label").toString() == label) return row.toObject().value("value").toString();
    }
    return {};
}

// Enter in a dialog presses its default button; here it only leaves the field.
class FilterEdit : public QLineEdit {
public:
    using QLineEdit::QLineEdit;

protected:
    void keyPressEvent(QKeyEvent* event) override {
        if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
            focusNextChild();
        } else {
            QLineEdit::keyPressEvent(event);
        }
    }
};

// What the very broad rules reach, as one sentence.
static QString broadSummary(const PolicyView& view) {
    const int count = view.broadCount();
    QString text = count == 1 ? "1 rule is very broad" : QString("%1 rules are very broad").arg(count);
    if (!view.reaches().isEmpty()) text += ": " + view.reaches().join(", ");
    return text + ".";
}

// A yes-or-no question about a policy file: no scope and no rule to edit.
static int runPolicyReview(const QJsonObject& request, const QJsonObject& presentation) {
    const QString scope = request.value("scopes").toArray().at(0).toObject().value("value").toString();
    if (!presentation.value("listing").isObject() || scope != "once") return EXIT_FAILURE;

    QDialog dialog;
    dialog.setWindowTitle(request.value("summary").toString("agent-sandbox"));
    dialog.setWindowFlag(Qt::WindowMaximizeButtonHint);
    auto* layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(20, 20, 20, 16);
    layout->setSpacing(12);

    const QJsonArray context = request.value("context").toArray();
    const QString project = contextValue(context, "Project");
    const QString package = contextValue(context, "Package");

    auto* header = new QHBoxLayout();
    header->setSpacing(16);
    const QIcon shield = QIcon::fromTheme("security-medium", QIcon::fromTheme("dialog-question"));
    if (!shield.isNull()) {
        auto* icon = new QLabel(&dialog);
        icon->setPixmap(shield.pixmap(48, 48));
        icon->setAccessibleName("Approval");
        header->addWidget(icon, 0, Qt::AlignTop);
    }
    auto* titles = new QVBoxLayout();
    titles->setSpacing(3);
    auto* heading = makeLabel(presentation.value("heading").toString(), &dialog, "Request heading", false);
    setBold(heading, 4);
    titles->addWidget(heading);
    const QString name = project.section('/', -1, -1, QString::SectionSkipEmpty);
    auto* asks = makeLabel(
        QString("%1 is running in %2. Its policy file allows the actions below without asking you.")
            .arg(package.isEmpty() ? "A sandbox" : package, name.isEmpty() ? "a project" : name),
        &dialog, "Question", false
    );
    titles->addWidget(asks);
    auto* path = makeLabel(presentation.value("subject").toString(), &dialog, "Policy file");
    QFont pathFont = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    pathFont.setPointSizeF(QApplication::font().pointSizeF() * 0.9);
    path->setFont(pathFont);
    setMuted(path);
    titles->addWidget(path);
    header->addLayout(titles, 1);
    layout->addLayout(header);

    // Created first, so that Tab reaches it before the list.
    auto* filter = new FilterEdit(&dialog);
    auto* view = new PolicyView(&dialog);
    if (!view->setListing(presentation.value("listing").toObject())) return EXIT_FAILURE;

    if (view->broadCount() > 0) {
        auto* warning = makeLabel(broadSummary(*view), &dialog, "Warning", false);
        const QColor caution = cautionColor(dialog.palette());
        warning->setStyleSheet(QString(
            "QLabel { padding: 8px 12px; border-radius: 5px; color: %1; background-color: rgba(%2, %3, %4, 0.14); }"
        ).arg(caution.name()).arg(caution.red()).arg(caution.green()).arg(caution.blue()));
        layout->addWidget(warning);
    }
    if (view->ruleCount() > FILTER_FROM_RULES) {
        filter->setPlaceholderText(QString("Filter %1 rules").arg(view->ruleCount()));
        filter->setAccessibleName("Filter rules");
        filter->setClearButtonEnabled(true);
        const QIcon search = QIcon::fromTheme("edit-find");
        if (!search.isNull()) filter->addAction(search, QLineEdit::LeadingPosition);
        QObject::connect(filter, &QLineEdit::textChanged, view, &PolicyView::setFilter);
        layout->addWidget(filter);
    } else {
        filter->hide();
    }
    layout->addWidget(view, 1);

    for (const QJsonValue& row : presentation.value("details").toArray()) {
        auto* note = makeLabel(row.toObject().value("value").toString(), &dialog, row.toObject().value("label").toString(), false);
        setMuted(note);
        layout->addWidget(note);
    }
    auto* errorLabel = makeErrorLabel(&dialog);
    layout->addWidget(errorLabel);

    auto* buttons = new QHBoxLayout();
    buttons->setSpacing(8);
    auto* refuse = new QPushButton(QIcon::fromTheme("dialog-cancel"), "Not for this session", &dialog);
    auto* allow = new QPushButton(QIcon::fromTheme("dialog-ok-apply"), "Allow policy", &dialog);
    refuse->setToolTip("The sandbox asks for each action as usual. The next session asks about this file again.");
    allow->setToolTip("Use this file now and in later sessions.");
    refuse->setDefault(true);
    const int buttonWidth = std::max(refuse->sizeHint().width(), allow->sizeHint().width()) + 16;
    refuse->setMinimumWidth(buttonWidth);
    allow->setMinimumWidth(buttonWidth);
    buttons->addStretch(1);
    buttons->addWidget(refuse);
    buttons->addWidget(allow);
    layout->addLayout(buttons);

    QObject::connect(refuse, &QPushButton::clicked, &dialog, [&]() { submitAnswer(dialog, errorLabel, "deny", scope, {}); });
    QObject::connect(allow, &QPushButton::clicked, &dialog, [&]() { submitAnswer(dialog, errorLabel, "allow", scope, {}); });

    // As tall as the open groups need, within most of the screen. Row heights
    // depend on the width, so the dialog is laid out once before it appears.
    const QRect screen = dialog.screen()->availableGeometry();
    const int width = std::min(680, screen.width());
    dialog.setMinimumWidth(480);
    view->setMinimumHeight(90);
    dialog.resize(width, 600);
    dialog.setAttribute(Qt::WA_DontShowOnScreen);
    dialog.show();
    const int height = dialog.height() - view->height() + view->contentHeight();
    dialog.hide();
    dialog.setAttribute(Qt::WA_DontShowOnScreen, false);
    dialog.resize(width, std::min(height, screen.height() * 4 / 5));
    refuse->setFocus();
    return dialog.exec() == QDialog::Accepted ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int runReview() {
    QJsonObject request;
    if (!readJsonObject(readBoundedLine(), &request)) return EXIT_FAILURE;
    const QJsonValue rawPresentation = request.value("presentation");
    if (request.value("version").toInt() != 1 || !request.value("summary").isString() ||
        !request.value("context").isArray() || !request.value("scopes").isArray() ||
        !request.value("fields").isArray() || !rawPresentation.isObject()) {
        return EXIT_FAILURE;
    }
    const QJsonObject presentation = rawPresentation.toObject();
    const QJsonValue rawDetails = presentation.value("details");
    const QJsonValue rawWarning = presentation.value("warning");
    if (!presentation.value("heading").isString() || !presentation.value("subject").isString() ||
        (!rawDetails.isUndefined() && !rawDetails.isArray()) ||
        (!rawWarning.isUndefined() && !rawWarning.isString())) {
        return EXIT_FAILURE;
    }
    const QJsonArray presentationDetails = rawDetails.toArray();
    const QString presentationWarning = rawWarning.toString();
    if (presentation.contains("listing")) return runPolicyReview(request, presentation);

    QDialog dialog;
    const QString summary = request.value("summary").toString();
    dialog.setWindowTitle(summary.isEmpty() ? "agent-sandbox approval" : summary);
    dialog.setMinimumWidth(520);
    auto* layout = new QVBoxLayout(&dialog);

    auto* heading = makeLabel(presentation.value("heading").toString(), &dialog, "Request heading", false);
    setBold(heading, 2);
    layout->addWidget(heading);

    auto* subject = makeLabel(presentation.value("subject").toString(), &dialog, "Requested target");
    subject->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    subject->setContentsMargins(0, 2, 0, 2);
    layout->addWidget(subject);

    if (!presentationWarning.isEmpty()) {
        auto* warning = makeLabel(presentationWarning, &dialog, "Warning");
        warning->setStyleSheet(
            "QLabel { padding: 6px 10px; border-left: 3px solid #d97706; "
            "background-color: rgba(217, 119, 6, 0.14); border-radius: 3px; }"
        );
        layout->addWidget(warning);
    }

    const QJsonArray context = request.value("context").toArray();
    if (!presentationDetails.isEmpty() || !context.isEmpty()) {
        auto* contextLayout = makeForm(4);
        contextLayout->setLabelAlignment(Qt::AlignLeft | Qt::AlignTop);
        contextLayout->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
        QPalette mutedPalette = dialog.palette();
        QColor mutedColor = mutedPalette.color(QPalette::WindowText);
        mutedColor.setAlphaF(0.65);
        mutedPalette.setColor(QPalette::WindowText, mutedColor);

        const auto appendRows = [&](const QJsonArray& rows) {
            for (const QJsonValue& raw : rows) {
                const QJsonObject item = raw.toObject();
                if (!item.value("label").isString() || !item.value("value").isString()) return false;
                const QString label = item.value("label").toString();
                const QString value = item.value("value").toString();
                auto* keyLabel = makeLabel(label, &dialog, label);
                keyLabel->setPalette(mutedPalette);
                auto* valLabel = makeLabel(value, &dialog, label);
                valLabel->setToolTip(value);
                valLabel->setAccessibleDescription(value);
                contextLayout->addRow(keyLabel, valLabel);
            }
            return true;
        };
        if (!appendRows(presentationDetails)) return EXIT_FAILURE;
        if (!presentationDetails.isEmpty() && !context.isEmpty()) {
            auto* divider = new QFrame(&dialog);
            divider->setFrameShape(QFrame::HLine);
            divider->setFrameShadow(QFrame::Sunken);
            contextLayout->addRow(divider);
        }
        if (!appendRows(context)) return EXIT_FAILURE;
        layout->addLayout(contextLayout);
    }

    auto* scope = new QComboBox(&dialog);
    if (!populateCombo(scope, request.value("scopes").toArray()) ||
        scope->count() == 0 || scope->itemData(0).toString() != "once") {
        return EXIT_FAILURE;
    }
    auto* scopeLayout = new QFormLayout();
    scopeLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    scopeLayout->addRow("Scope:", scope);
    layout->addLayout(scopeLayout);

    auto* targets = new QWidget(&dialog);
    auto* targetSection = new QVBoxLayout(targets);
    targetSection->setContentsMargins(0, 6, 0, 0);
    targetSection->setSpacing(4);
    auto* targetHeading = makeLabel("Future request rule", targets, "Future request rule", false);
    setBold(targetHeading);
    targetSection->addWidget(targetHeading);
    auto* targetLayout = makeForm();
    targetSection->addLayout(targetLayout);

    QHash<QString, QWidget*> controls;
    QList<QWidget*> fieldOrder;
    for (const QJsonValue& raw : request.value("fields").toArray()) {
        const QJsonObject field = raw.toObject();
        const QString id = field.value("id").toString();
        const QString label = field.value("label").toString();
        const QString kind = field.value("kind").toString();
        if (id.isEmpty() || label.isEmpty() || controls.contains(id) || !field.value("value").isString()) {
            return EXIT_FAILURE;
        }
        const QString value = field.value("value").toString();
        QWidget* control = nullptr;
        if (kind == "text") {
            control = new QLineEdit(value, targets);
        } else if (kind == "choice" && field.value("options").isArray()) {
            auto* combo = new QComboBox(targets);
            if (!populateCombo(combo, field.value("options").toArray())) return EXIT_FAILURE;
            const int selected = combo->findData(value);
            if (combo->count() == 0 || selected < 0) return EXIT_FAILURE;
            combo->setCurrentIndex(selected);
            control = combo;
        } else {
            return EXIT_FAILURE;
        }
        control->setAccessibleName(label);
        controls.insert(id, control);
        fieldOrder.append(control);
        targetLayout->addRow(label + ":", control);
    }

    auto* targetScroll = new QScrollArea(&dialog);
    targetScroll->setFrameShape(QFrame::NoFrame);
    targetScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    targetScroll->setWidgetResizable(true);
    targetScroll->setWidget(targets);
    // The area's own size hint stops at 24 text lines whatever it holds, so
    // its minimum height is what keeps a rule that fits from scrolling.
    const int ruleHeight = targets->sizeHint().height();
    const int ruleRows = targetLayout->rowCount();
    targetScroll->setMinimumHeight(
        ruleRows > MAX_VISIBLE_RULE_ROWS ? ruleHeight * MAX_VISIBLE_RULE_ROWS / ruleRows : ruleHeight
    );
    layout->addWidget(targetScroll);

    auto* errorLabel = makeErrorLabel(&dialog);
    layout->addWidget(errorLabel);

    auto* buttons = new QHBoxLayout();
    auto* deny = new QPushButton("Deny once", &dialog);
    auto* allow = new QPushButton("Allow once", &dialog);
    deny->setDefault(true);
    deny->setAutoDefault(true);
    deny->setFocus();
    // Keep both buttons at one stable width across scope changes, sized to
    // the widest scope label plus comfortable padding, so the text never
    // sits flush against the button edges.
    const auto fm = deny->fontMetrics();
    const int buttonMinWidth = std::max(
        fm.horizontalAdvance("Deny for this package everywhere"),
        fm.horizontalAdvance("Allow for this package everywhere")
    ) + 64;
    deny->setMinimumWidth(buttonMinWidth);
    allow->setMinimumWidth(buttonMinWidth);
    buttons->addStretch(1);
    buttons->addWidget(deny);
    buttons->addWidget(allow);
    layout->addLayout(buttons);

    QWidget* lastTab = scope;
    for (QWidget* control : fieldOrder) {
        QWidget::setTabOrder(lastTab, control);
        lastTab = control;
    }
    QWidget::setTabOrder(lastTab, deny);
    QWidget::setTabOrder(deny, allow);

    const auto submit = [&](const QString& action) {
        QJsonObject values;
        for (auto it = controls.constBegin(); it != controls.constEnd(); ++it) {
            if (auto* edit = qobject_cast<QLineEdit*>(it.value())) {
                values.insert(it.key(), edit->text());
            } else if (auto* combo = qobject_cast<QComboBox*>(it.value())) {
                values.insert(it.key(), combo->currentData().toString());
            }
        }
        submitAnswer(dialog, errorLabel, action, scope->currentData().toString(), values);
    };
    QObject::connect(deny, &QPushButton::clicked, &dialog, [&]() { submit("deny"); });
    QObject::connect(allow, &QPushButton::clicked, &dialog, [&]() { submit("allow"); });
    const auto updateScope = [&]() {
        const QString scopeValue = scope->currentData().toString();
        const QString suffix = scopeSuffix(scopeValue);
        targets->setEnabled(scopeValue != "once");
        deny->setText("Deny " + suffix);
        allow->setText("Allow " + suffix);
    };
    QObject::connect(scope, qOverload<int>(&QComboBox::currentIndexChanged), &dialog, [&](int) {
        updateScope();
    });
    updateScope();
    return dialog.exec() == QDialog::Accepted ? EXIT_SUCCESS : EXIT_FAILURE;
}

int main(int argc, char* argv[]) {
    bool review = false;
    enum { OPT_REVIEW = 256 };
    static struct option long_opts[] = {
        {"review", no_argument, nullptr, OPT_REVIEW},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };
    for (int ch; (ch = getopt_long(argc, argv, "h", long_opts, nullptr)) != -1;) {
        if (ch == OPT_REVIEW) {
            review = true;
        } else {
            usage(ch == 'h' ? stdout : stderr, argv[0]);
        }
    }
    if (!review || optind < argc) usage(stderr, argv[0]);

    QApplication app(argc, argv);
    QApplication::setApplicationName("agent-sandbox");
    return runReview();
}
