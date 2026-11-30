import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

abstract final class PolkeyColors {
  static const Color background = Color(0xFF08090C);
  static const Color surface = Color(0xFF0E1015);
  static const Color raised = Color(0xFF171A21);
  static const Color line = Color(0xFF232731);
  static const Color lineHigh = Color(0xFF474D5C);
  static const Color text = Color(0xFFF2EDE4);
  static const Color soft = Color(0xFFC9C4BA);
  static const Color mute = Color(0xFF8F94A3);
  static const Color accent = Color(0xFFFF4D1C);
  static const Color accentInk = Color(0xFF130400);
  static const Color ok = Color(0xFF7EE2A8);
  static const Color warn = Color(0xFFFFB224);
  static const Color bad = Color(0xFFFF5C7A);
}

const String polkeyFont = 'PolkeyMono';

const BeveledRectangleBorder cutShape = BeveledRectangleBorder(
  borderRadius:
      BorderRadius.only(topRight: Radius.circular(9), bottomLeft: Radius.circular(9)),
);

const RoundedRectangleBorder squareShape = RoundedRectangleBorder();

RoundedRectangleBorder _framed(Color color) =>
    RoundedRectangleBorder(side: BorderSide(color: color));

TextStyle _type(double size, {FontWeight weight = FontWeight.w400, Color? color, double? spacing}) =>
    TextStyle(
        fontFamily: polkeyFont,
        fontSize: size,
        fontWeight: weight,
        color: color,
        letterSpacing: spacing ?? 0,
        height: 1.4);

ButtonStyle dangerButtonStyle() => ButtonStyle(
      foregroundColor: WidgetStateProperty.resolveWith((states) => states.contains(WidgetState.disabled)
          ? PolkeyColors.bad.withValues(alpha: 0.4)
          : PolkeyColors.bad),
      side: WidgetStateProperty.resolveWith((states) => BorderSide(
          color: PolkeyColors.bad
              .withValues(alpha: states.contains(WidgetState.disabled) ? 0.2 : 0.5))),
    );

ThemeData polkeyTheme() {
  const scheme = ColorScheme(
    brightness: Brightness.dark,
    primary: PolkeyColors.text,
    onPrimary: PolkeyColors.background,
    primaryContainer: PolkeyColors.accent,
    onPrimaryContainer: PolkeyColors.accentInk,
    secondary: PolkeyColors.accent,
    onSecondary: PolkeyColors.accentInk,
    secondaryContainer: PolkeyColors.raised,
    onSecondaryContainer: PolkeyColors.text,
    tertiary: PolkeyColors.warn,
    onTertiary: PolkeyColors.accentInk,
    error: PolkeyColors.bad,
    onError: PolkeyColors.background,
    surface: PolkeyColors.background,
    onSurface: PolkeyColors.text,
    onSurfaceVariant: PolkeyColors.mute,
    surfaceContainerLowest: PolkeyColors.background,
    surfaceContainerLow: PolkeyColors.surface,
    surfaceContainer: PolkeyColors.surface,
    surfaceContainerHigh: PolkeyColors.raised,
    surfaceContainerHighest: PolkeyColors.raised,
    outline: PolkeyColors.lineHigh,
    outlineVariant: PolkeyColors.line,
    surfaceTint: Colors.transparent,
  );
  final buttonText = _type(13, weight: FontWeight.w700);
  const buttonSize = Size(64, 46);
  const field = OutlineInputBorder(
      borderRadius: BorderRadius.zero, borderSide: BorderSide(color: PolkeyColors.line));
  return ThemeData(
    brightness: Brightness.dark,
    colorScheme: scheme,
    fontFamily: polkeyFont,
    scaffoldBackgroundColor: PolkeyColors.background,
    canvasColor: PolkeyColors.raised,
    textTheme: TextTheme(
      titleLarge: _type(18, weight: FontWeight.w700),
      titleMedium: _type(14, weight: FontWeight.w700),
      bodyLarge: _type(14),
      bodyMedium: _type(13),
      bodySmall: _type(11, color: PolkeyColors.mute),
      labelLarge: buttonText,
    ),
    appBarTheme: AppBarTheme(
      backgroundColor: PolkeyColors.background,
      foregroundColor: PolkeyColors.text,
      elevation: 0,
      scrolledUnderElevation: 0,
      titleTextStyle: _type(15, weight: FontWeight.w700, color: PolkeyColors.text, spacing: 0.8),
      shape: const Border(bottom: BorderSide(color: PolkeyColors.line)),
      systemOverlayStyle: SystemUiOverlayStyle.light.copyWith(
          statusBarColor: Colors.transparent,
          systemNavigationBarColor: PolkeyColors.background),
    ),
    filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
            shape: cutShape, minimumSize: buttonSize, textStyle: buttonText)),
    outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
            shape: squareShape,
            minimumSize: buttonSize,
            textStyle: buttonText,
            foregroundColor: PolkeyColors.text,
            side: const BorderSide(color: PolkeyColors.lineHigh))),
    textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
            shape: squareShape, textStyle: buttonText, foregroundColor: PolkeyColors.soft)),
    iconButtonTheme: IconButtonThemeData(
        style: IconButton.styleFrom(shape: squareShape, foregroundColor: PolkeyColors.soft)),
    floatingActionButtonTheme: const FloatingActionButtonThemeData(
        backgroundColor: PolkeyColors.accent,
        foregroundColor: PolkeyColors.accentInk,
        elevation: 0,
        shape: cutShape),
    cardTheme: CardThemeData(
        color: PolkeyColors.surface,
        elevation: 0,
        clipBehavior: Clip.antiAlias,
        shape: _framed(PolkeyColors.line)),
    inputDecorationTheme: InputDecorationThemeData(
      filled: true,
      fillColor: PolkeyColors.raised,
      border: field,
      enabledBorder: field,
      focusedBorder: field.copyWith(borderSide: const BorderSide(color: PolkeyColors.accent)),
      labelStyle: _type(13, color: PolkeyColors.mute),
      floatingLabelStyle: _type(13, color: PolkeyColors.accent),
      prefixIconColor: PolkeyColors.mute,
    ),
    textSelectionTheme: TextSelectionThemeData(
        cursorColor: PolkeyColors.accent,
        selectionColor: PolkeyColors.accent.withValues(alpha: 0.35),
        selectionHandleColor: PolkeyColors.accent),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: PolkeyColors.background,
      indicatorColor: PolkeyColors.accent,
      indicatorShape: cutShape,
      height: 68,
      iconTheme: WidgetStateProperty.resolveWith((states) => IconThemeData(
          color: states.contains(WidgetState.selected)
              ? PolkeyColors.accentInk
              : PolkeyColors.mute)),
      labelTextStyle: WidgetStateProperty.resolveWith((states) => _type(11,
          weight: FontWeight.w700,
          spacing: 0.8,
          color: states.contains(WidgetState.selected) ? PolkeyColors.text : PolkeyColors.mute)),
    ),
    dialogTheme: DialogThemeData(
        backgroundColor: PolkeyColors.surface,
        shape: _framed(PolkeyColors.accent),
        titleTextStyle: _type(15, weight: FontWeight.w700, color: PolkeyColors.text),
        contentTextStyle: _type(13, color: PolkeyColors.soft)),
    snackBarTheme: SnackBarThemeData(
        backgroundColor: PolkeyColors.raised,
        contentTextStyle: _type(12, weight: FontWeight.w700, color: PolkeyColors.text),
        behavior: SnackBarBehavior.floating,
        shape: _framed(PolkeyColors.lineHigh),
        elevation: 0),
    popupMenuTheme: PopupMenuThemeData(
        color: PolkeyColors.raised,
        shape: _framed(PolkeyColors.lineHigh),
        textStyle: _type(13, color: PolkeyColors.text)),
    progressIndicatorTheme: const ProgressIndicatorThemeData(
        color: PolkeyColors.text,
        linearTrackColor: PolkeyColors.line,
        linearMinHeight: 3,
        borderRadius: BorderRadius.zero),
    checkboxTheme: CheckboxThemeData(
      shape: squareShape,
      side: const BorderSide(color: PolkeyColors.lineHigh, width: 1.5),
      fillColor: WidgetStateProperty.resolveWith((states) =>
          states.contains(WidgetState.selected) ? PolkeyColors.accent : PolkeyColors.raised),
      checkColor: WidgetStateProperty.all(PolkeyColors.accentInk),
    ),
    listTileTheme: ListTileThemeData(
        iconColor: PolkeyColors.mute,
        titleTextStyle: _type(14, color: PolkeyColors.text),
        subtitleTextStyle: _type(11, color: PolkeyColors.mute)),
    dividerTheme: const DividerThemeData(color: PolkeyColors.line),
  );
}
