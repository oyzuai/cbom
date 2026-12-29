#[path = "lookups/assertions.rs"]
mod assertions;
#[allow(dead_code)]
mod made;
use assertions::{check, scan};

#[test]
fn java_reads_parameter_fields_on_values() {
    check(
        &scan(include_bytes!("lookups/value.java"), "value.java", true),
        &["Kyber512", "Kyber768"],
        &[],
    );
}

#[test]
fn java_reports_undetermined_parameter_fields_on_class_objects() {
    check(
        &scan(
            include_bytes!("lookups/reflection.java"),
            "reflection.java",
            true,
        ),
        &[],
        &["KyberParameterSpec.getField"],
    );
    check(
        &scan(
            include_bytes!("lookups/ReflectionForms.java"),
            "ReflectionForms.java",
            true,
        ),
        &[],
        &[
            "KyberParameterSpec.getDeclaredField",
            "KyberParameterSpec.getFields",
            "KyberParameterSpec.getDeclaredFields",
        ],
    );
}

#[test]
fn kotlin_reads_parameter_fields_and_reports_class_object_lookups() {
    check(
        &scan(include_bytes!("lookups/Value.kt"), "Value.kt", true),
        &["Kyber768"],
        &[],
    );
    check(
        &scan(
            include_bytes!("lookups/Reflection.kt"),
            "Reflection.kt",
            true,
        ),
        &[],
        &[
            "KyberParameterSpec.getDeclaredFields",
            "KyberParameterSpec.members",
            "KyberParameterSpec.staticProperties",
            "KyberParameterSpec.declaredMemberProperties",
        ],
    );
}

#[test]
fn ordinary_values_and_class_metadata_stay_covered() {
    for (path, bytes) in [
        (
            "CleanValue.java",
            include_bytes!("lookups/CleanValue.java").as_slice(),
        ),
        (
            "CleanValue.kt",
            include_bytes!("lookups/CleanValue.kt").as_slice(),
        ),
        (
            "CleanReflection.java",
            include_bytes!("lookups/CleanReflection.java").as_slice(),
        ),
        (
            "CleanReflection.kt",
            include_bytes!("lookups/CleanReflection.kt").as_slice(),
        ),
    ] {
        check(&scan(bytes, path, true), &[], &[]);
    }
}

#[test]
fn class_flow_looks_at_the_receiver_of_field_queries() {
    let parameter = "org/bouncycastle/pqc/jcajce/spec/KyberParameterSpec";
    for (owner, method, descriptor, needs_name) in [
        (
            "java/lang/Class",
            "getField",
            "(Ljava/lang/String;)Ljava/lang/reflect/Field;",
            true,
        ),
        (
            "java/lang/Class",
            "getDeclaredField",
            "(Ljava/lang/String;)Ljava/lang/reflect/Field;",
            true,
        ),
        (
            "java/lang/Class",
            "getFields",
            "()[Ljava/lang/reflect/Field;",
            false,
        ),
        (
            "java/lang/Class",
            "getDeclaredFields",
            "()[Ljava/lang/reflect/Field;",
            false,
        ),
        (
            "kotlin/reflect/KClass",
            "getMembers",
            "()Ljava/util/Collection;",
            false,
        ),
        (
            "kotlin/reflect/full/KClasses",
            "getStaticProperties",
            "(Lkotlin/reflect/KClass;)Ljava/util/Collection;",
            false,
        ),
    ] {
        let mut class = made::Class::default();
        let mut code = class.load_class(parameter);
        if owner.starts_with("kotlin/") {
            code.extend(class.call(
                "kotlin/jvm/internal/Reflection",
                "getOrCreateKotlinClass",
                "(Ljava/lang/Class;)Lkotlin/reflect/KClass;",
            ));
        }
        if needs_name {
            code.extend(class.load("kyber768"));
        }
        if owner == "kotlin/reflect/full/KClasses" {
            code.extend(class.call(owner, method, descriptor));
        } else {
            code.extend(class.call_on(owner, method, descriptor));
        }
        code.extend([0x57, 0xb1]);
        check(
            &scan(&class.build("Caller", &[code]), "Caller.class", false),
            &[],
            &[&format!("KyberParameterSpec.{method}")],
        );
    }
}

#[test]
fn class_flow_leaves_metadata_and_unrelated_fields_covered() {
    let mut class = made::Class::default();
    let mut code = class.load_class("org/bouncycastle/pqc/jcajce/spec/KyberParameterSpec");
    code.extend(class.call_on("java/lang/Class", "getName", "()Ljava/lang/String;"));
    code.push(0x57);
    code.extend(class.load_class("java/lang/String"));
    code.extend(class.call_on(
        "java/lang/Class",
        "getFields",
        "()[Ljava/lang/reflect/Field;",
    ));
    code.extend([0x57, 0xb1]);
    check(
        &scan(&class.build("Caller", &[code]), "Caller.class", false),
        &[],
        &[],
    );
}
