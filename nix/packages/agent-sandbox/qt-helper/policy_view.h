#pragma once

#include <QJsonObject>
#include <QTreeWidget>

// The rules of a policy file as collapsible groups. Rules wrap instead of
// being cut short, so everything the user agrees to can be read.
class PolicyView : public QTreeWidget {
    Q_OBJECT

public:
    explicit PolicyView(QWidget* parent = nullptr);

    // False when `listing` is not a policy listing.
    bool setListing(const QJsonObject& listing);
    void setFilter(const QString& text);

    int ruleCount() const { return ruleCount_; }
    // What the very broad rules reach, without repetition.
    const QStringList& reaches() const { return reaches_; }
    // Very broad rules, those left out of the list included.
    int broadCount() const { return broadCount_; }
    // Height that shows the expanded groups without scrolling.
    int contentHeight() const;

protected:
    void keyPressEvent(QKeyEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    void changeEvent(QEvent* event) override;

private:
    int ruleCount_ = 0;
    int broadCount_ = 0;
    QStringList reaches_;
};

// Amber that stays readable on the palette's background.
QColor cautionColor(const QPalette& palette);
QColor mutedColor(const QPalette& palette);
