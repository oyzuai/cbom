class Rule {
    String name
    Closure body
    class Check { boolean passes(String text) { text.startsWith(name) } }
    static class Report { List lines = []; void add(String line) { lines << line } }
    Report run(List texts) {
        def report = new Report()
        def check = new Check()
        texts.each { if (check.passes(it)) report.add("${name}: ${it}") }
        report
    }
}
